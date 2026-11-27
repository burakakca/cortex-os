//! Decimal-aware canonical duration and byte-size unit extraction (`"0.5 s" == "500 ms"`,
//! `"1.5 GiB" == "1536 MiB"`, `"5 sn" == "5000 ms"`, `"2 MiB" == "2097152 B"`) with disambiguation
//! against spatial meters (`"2 m"`) and enumeration labels (`"step 1 b"`).

use super::normalize_tr_lower;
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
}

const ENUMERATION_PREFIXES: &[&str] = &[
    "step",
    "part",
    "phase",
    "section",
    "option",
    "case",
    "tier",
    "level",
    "rule",
    "item",
    "stage",
    "appendix",
    "clause",
    "madde",
    "adım",
    "adim",
    "aşama",
    "asama",
    "bölüm",
    "bolum",
    "seçenek",
    "secenek",
];

fn is_valid_thousands_groups(parts: &[&str]) -> bool {
    parts.len() >= 2
        && (1..=3).contains(&parts[0].len())
        && !parts[0].starts_with('0')
        && parts[1..].iter().all(|p| p.len() == 3)
}

/// Normalize numeric literals while distinguishing English thousands commas (`"5,000"` -> `"5000"`,
/// `"1,000,000"` -> `"1000000"`, `"1,500.5"` -> `"1500.5"`) from European decimal commas
/// (`"0,5"` -> `"0.5"`, `"1,5"` -> `"1.5"`) and rejecting dotted version numbers (`"3.3.0"`).
fn normalize_unit_numeric_literal(raw: &str) -> Option<String> {
    let has_comma = raw.contains(',');
    let has_dot = raw.contains('.');
    let normalized = match (has_comma, has_dot) {
        (false, false) => raw.to_string(),
        (false, true) => {
            if raw.matches('.').count() > 1 {
                return None;
            }
            raw.to_string()
        }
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
            let last_comma = raw.rfind(',').unwrap();
            let last_dot = raw.rfind('.').unwrap();
            if last_comma < last_dot {
                // English thousands `,` + decimal `.` (e.g. `"1,500.5"`)
                let (int_part, frac_part) = raw.split_once('.')?;
                if frac_part.contains(['.', ',']) {
                    return None;
                }
                let groups: Vec<&str> = int_part.split(',').collect();
                if !is_valid_thousands_groups(&groups) {
                    return None;
                }
                format!("{}.{frac_part}", groups.concat())
            } else {
                // European thousands `.` + decimal `,` (e.g. `"1.500,5"`)
                let (int_part, frac_part) = raw.split_once(',')?;
                if frac_part.contains(['.', ',']) {
                    return None;
                }
                let groups: Vec<&str> = int_part.split('.').collect();
                if !is_valid_thousands_groups(&groups) {
                    return None;
                }
                format!("{}.{frac_part}", groups.concat())
            }
        }
    };
    normalized.parse::<f64>().ok().map(|_| normalized)
}

fn tokenize_unit_stream(sentence: &str) -> Vec<UnitToken> {
    let chars: Vec<char> = sentence.chars().collect();
    let mut tokens: Vec<UnitToken> = Vec::new();
    let mut i = 0usize;
    let mut saw_ws = true;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_ascii_digit() {
            let start = i;
            while i < chars.len() {
                if chars[i].is_ascii_digit()
                    || (matches!(chars[i], '.' | ',')
                        && i + 1 < chars.len()
                        && chars[i + 1].is_ascii_digit())
                {
                    i += 1;
                } else {
                    break;
                }
            }
            let raw: String = chars[start..i].iter().collect();
            let parsed = normalize_unit_numeric_literal(&raw);
            let is_numeric = parsed.is_some();
            tokens.push(UnitToken {
                lower: parsed.unwrap_or_else(|| raw.clone()),
                raw,
                is_numeric,
                preceded_by_ws: saw_ws,
            });
            saw_ws = false;
        } else if ch.is_alphabetic() {
            let start = i;
            while i < chars.len() && chars[i].is_alphabetic() {
                i += 1;
            }
            let raw: String = chars[start..i].iter().collect();
            let lower = normalize_tr_lower(&raw);
            tokens.push(UnitToken {
                raw,
                lower,
                is_numeric: false,
                preceded_by_ws: saw_ws,
            });
            saw_ws = false;
        } else {
            saw_ws = true;
            i += 1;
        }
    }
    tokens
}

fn scale_unit_value(num: f64, multiplier: f64) -> Option<u64> {
    let scaled = (num * multiplier).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (u64::MAX as f64) {
        return None;
    }
    Some(scaled as u64)
}

/// Normalize duration and byte-size expressions (`0.5 s == 500 ms`, `1.5 GiB == 1536 MiB`,
/// `5 sn == 5000 ms`, `2 MiB == 2097152 B`) into canonical `(base_unit, base_value)` tuples (§3.3).
/// Rejects ambiguous space-separated meters (`"2 m"`) and enumeration labels (`"step 1 b"`).
pub fn extract_canonical_unit_params(sentence: &str) -> Vec<CanonicalUnitParam> {
    let tokens = tokenize_unit_stream(sentence);
    let mut out = BTreeSet::new();
    let mut i = 0usize;

    while i + 1 < tokens.len() {
        if tokens[i].is_numeric
            && let Ok(num) = tokens[i].lower.parse::<f64>()
        {
            let unit_tok = &tokens[i + 1];
            let prev_is_enum = i > 0 && ENUMERATION_PREFIXES.contains(&tokens[i - 1].lower.as_str());
            let attached = !unit_tok.preceded_by_ws;

            let mapped: Option<(&'static str, f64)> = match unit_tok.lower.as_str() {
                "ms" | "milisaniye" | "millisecond" | "milliseconds" => Some(("ms", 1.0)),
                "sn" | "sec" | "secs" | "saniye" | "second" | "seconds" => Some(("ms", 1_000.0)),
                "s" if !prev_is_enum => Some(("ms", 1_000.0)),
                "min" | "mins" | "dk" | "dakika" | "minute" | "minutes" => Some(("ms", 60_000.0)),
                // Bare `m` only matches compact duration literals (`5m`, `15m`), never space-separated `"2 m"` meters.
                "m" if attached && !prev_is_enum => Some(("ms", 60_000.0)),
                "hr" | "hrs" | "saat" | "hour" | "hours" => Some(("ms", 3_600_000.0)),
                "h" if !prev_is_enum => Some(("ms", 3_600_000.0)),
                "day" | "days" | "gün" | "gun" => Some(("ms", 86_400_000.0)),
                "d" if !prev_is_enum => Some(("ms", 86_400_000.0)),
                "byte" | "bytes" | "bayt" => Some(("B", 1.0)),
                // Bare `b`/`B` requires uppercase `"B"` (e.g. `"2097152 B"`, `"64B"`) and never enumeration labels (`"step 1 b"`).
                "b" if unit_tok.raw == "B" && !prev_is_enum => Some(("B", 1.0)),
                "kb" => Some(("B", 1_000.0)),
                "kib" => Some(("B", 1_024.0)),
                "mb" => Some(("B", 1_000_000.0)),
                "mib" => Some(("B", 1_048_576.0)),
                "gb" => Some(("B", 1_000_000_000.0)),
                "gib" => Some(("B", 1_073_741_824.0)),
                _ => None,
            };

            if let Some((base_unit, mult)) = mapped
                && let Some(base_value) = scale_unit_value(num, mult)
            {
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

pub(crate) fn unit_params_conflict(
    event_units: &[CanonicalUnitParam],
    node_units: &[CanonicalUnitParam],
) -> bool {
    if event_units.is_empty() {
        return false;
    }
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
