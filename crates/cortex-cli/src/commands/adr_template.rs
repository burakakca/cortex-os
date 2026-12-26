//! Shared concise MADR starter template rendering and slug/title validation for
//! `cortex adr new` and read-only `cortex adr new-id --template`.

#![forbid(unsafe_code)]

use crate::cli::AdrPresetArg;
use cortex_core::schema::{Reversibility, Sensitivity};
use cortex_core::yaml_lite::yaml_quote_string;

/// Maximum allowed `<slug>` length in ASCII bytes.
pub const MAX_ADR_SLUG_LEN: usize = 64;

/// Maximum allowed `--title` length in Unicode scalar values.
pub const MAX_ADR_TITLE_CHARS: usize = 200;

/// Validate an ASCII lowercase kebab-case ADR slug (`^[a-z0-9]+(?:-[a-z0-9]+)*$`, `1..=64`).
pub fn validate_adr_slug(raw: &str) -> Result<&str, String> {
    if raw.is_empty() || raw.len() > MAX_ADR_SLUG_LEN {
        return Err(format!(
            "invalid ADR slug `{raw}`: length must be 1..={MAX_ADR_SLUG_LEN} ASCII characters"
        ));
    }
    let bytes = raw.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return Err(format!(
            "invalid ADR slug `{raw}`: must start and end with [a-z0-9]"
        ));
    }
    let mut prev_dash = false;
    for &b in bytes {
        if b == b'-' {
            if prev_dash {
                return Err(format!(
                    "invalid ADR slug `{raw}`: consecutive hyphens are forbidden"
                ));
            }
            prev_dash = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_dash = false;
        } else {
            return Err(format!(
                "invalid ADR slug `{raw}`: use lowercase ASCII kebab-case [a-z0-9-]"
            ));
        }
    }
    Ok(raw)
}

fn is_forbidden_title_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Validate a human-provided ADR title against control, newline, bidi, and zero-width characters.
pub fn validate_adr_title(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid ADR title: title must not be empty".to_string());
    }
    if trimmed.chars().count() > MAX_ADR_TITLE_CHARS {
        return Err(format!(
            "invalid ADR title: exceeds {MAX_ADR_TITLE_CHARS} characters"
        ));
    }
    if trimmed.chars().any(is_forbidden_title_char) {
        return Err(
            "invalid ADR title: control, newline, bidi, and zero-width characters are forbidden"
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

/// Convert a validated kebab-case `<slug>` into a clean sentence-case default title.
pub fn title_from_slug(slug: &str) -> String {
    let spaced = slug.replace('-', " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => "Untitled Decision".to_string(),
    }
}

/// Return the canonical [`Reversibility`] associated with an [`AdrPresetArg`].
pub const fn preset_reversibility(preset: AdrPresetArg) -> Reversibility {
    match preset {
        AdrPresetArg::Standard => Reversibility::OneWayDoor,
        AdrPresetArg::Lightweight => Reversibility::TwoWayDoor,
    }
}

/// Render a concise, lint-clean `PROVISIONAL` MADR starter document for `uid`.
///
/// Both `standard` (`one_way_door`) and `lightweight` (`two_way_door`) include all four
/// recommended MADR sections (`Context`, `Decision`, `Alternatives Considered`, `Consequences`)
/// so the scaffolded file passes `cortex adr lint` with zero errors and zero warnings.
pub fn render_adr_template(
    uid: &str,
    title: &str,
    date_utc: &str,
    preset: AdrPresetArg,
    sensitivity: Sensitivity,
) -> String {
    let reversibility = preset_reversibility(preset);
    let quoted_title = yaml_quote_string(title);
    let risk_tag = match preset {
        AdrPresetArg::Standard => "one_way_door",
        AdrPresetArg::Lightweight => "two_way_door",
    };

    let mut out = String::with_capacity(1024);
    out.push_str("---\n");
    out.push_str(&format!("uid: {uid}\n"));
    out.push_str(&format!("title: {quoted_title}\n"));
    out.push_str("node_type: DECISION\n");
    out.push_str(&format!("reversibility: {}\n", reversibility.as_str()));
    out.push_str("epistemic_status: PROVISIONAL\n");
    out.push_str(&format!("sensitivity: {}\n", sensitivity.as_str()));
    out.push_str(&format!("valid_from: {date_utc}\n"));
    out.push_str("review_horizon_days: 180\n");
    out.push_str("path_globs: []\n");
    out.push_str(&format!("risk_tags:\n  - {risk_tag}\n"));
    out.push_str("---\n\n");

    out.push_str(&format!("# {uid}: {title}\n\n"));
    out.push_str("## Context\n\n");
    out.push_str("Describe the architectural problem, constraints, and forces driving this decision.\n\n");
    out.push_str("## Decision\n\n");
    out.push_str("State the binding architectural contract and invariants concisely.\n\n");
    out.push_str("## Alternatives Considered\n\n");
    out.push_str("- **Alternative A:** Summarize pros, cons, and why it was rejected.\n\n");
    out.push_str("## Consequences\n\n");
    out.push_str("- **Positive:** Key benefits enabled by this contract.\n");
    out.push_str("- **Trade-offs:** Known costs, constraints, or operational risks.\n");

    if preset == AdrPresetArg::Standard {
        out.push_str("\n## Steelman Coverage\n\n");
        out.push_str(
            "- Record concise responses to each applicable blind spot from `cortex_steelman_challenge`.\n",
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::lint_adr_markdown;

    #[test]
    fn slug_and_title_validation_reject_unsafe_inputs() {
        assert_eq!(validate_adr_slug("safe-depends-on"), Ok("safe-depends-on"));
        assert_eq!(validate_adr_slug("a1"), Ok("a1"));
        assert!(validate_adr_slug("").is_err());
        assert!(validate_adr_slug("Upper-Case").is_err());
        assert!(validate_adr_slug("-leading").is_err());
        assert!(validate_adr_slug("trailing-").is_err());
        assert!(validate_adr_slug("double--dash").is_err());
        assert!(validate_adr_slug("../escape").is_err());
        assert!(validate_adr_slug("a/b").is_err());
        assert!(validate_adr_slug(&"a".repeat(65)).is_err());

        assert_eq!(validate_adr_title("  Clean: Title  ").unwrap(), "Clean: Title");
        assert!(validate_adr_title("   ").is_err());
        assert!(validate_adr_title("Line1\nLine2").is_err());
        assert!(validate_adr_title("bidi\u{202E}attack").is_err());
        assert!(validate_adr_title(&"x".repeat(201)).is_err());
    }

    #[test]
    fn both_presets_lint_clean_with_zero_errors_and_zero_warnings() {
        for preset in [AdrPresetArg::Standard, AdrPresetArg::Lightweight] {
            let md = render_adr_template(
                "ADR-20261226-AA11BB",
                "Storage encryption boundary",
                "2026-12-26",
                preset,
                Sensitivity::Shareable,
            );
            let rep = lint_adr_markdown(&md, "docs/adr/ADR-20261226-AA11BB-storage.md");
            assert!(rep.ok, "preset {:?} errors: {:?}", preset, rep.findings);
            assert!(
                rep.findings.is_empty(),
                "preset {:?} unexpected findings: {:?}",
                preset,
                rep.findings
            );
        }
    }
}
