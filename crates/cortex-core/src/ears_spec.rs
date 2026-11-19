//! EARS (Easy Approach to Requirements Syntax) Markdown Parser and `PROVISIONAL`
//! ADR Generator (`P1-DEVFLOW`, `spec-to-adr`).
//!
//! Guarantees:
//! 1. **Fenced Code Block Isolation:** Any EARS-like syntax inside ```` ``` ```` or `~~~`
//!    fenced code blocks is unconditionally ignored.
//! 2. **Case-Insensitive Keyword Matching with Case-Preserving Clauses:** Recognizes
//!    `WHEN ... THE <sys> SHALL ...` (`EventDriven`), `WHILE ... THE <sys> SHALL ...` (`StateDriven`),
//!    `IF ... THEN THE <sys> SHALL ...` (`UnwantedBehavior`), `WHERE ... THE <sys> SHALL ...`
//!    (`OptionalFeature`), and `THE <sys> SHALL ...` (`Ubiquitous`).
//! 3. **Quarantine Invariant (`epistemic_status: PROVISIONAL`):** Generated ADR documents are
//!    strictly emitted as `epistemic_status: PROVISIONAL` and `reversibility: two_way_door`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Canonical EARS requirement clause pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EarsPattern {
    /// `THE <system> SHALL <response>`
    Ubiquitous,
    /// `WHEN <trigger> THE <system> SHALL <response>`
    EventDriven,
    /// `WHILE <state> THE <system> SHALL <response>`
    StateDriven,
    /// `IF <condition> THEN THE <system> SHALL <response>`
    UnwantedBehavior,
    /// `WHERE <feature> THE <system> SHALL <response>`
    OptionalFeature,
}

impl EarsPattern {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ubiquitous => "Ubiquitous",
            Self::EventDriven => "EventDriven",
            Self::StateDriven => "StateDriven",
            Self::UnwantedBehavior => "UnwantedBehavior",
            Self::OptionalFeature => "OptionalFeature",
        }
    }
}

/// Parsed EARS requirement extracted from a specification Markdown document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarsRequirement {
    /// 1-based requirement index within the specification.
    pub index: usize,
    pub pattern: EarsPattern,
    pub trigger: Option<String>,
    pub system: String,
    pub response: String,
    pub raw_line: String,
}

fn strip_markdown_line_prefix(raw_line: &str) -> &str {
    let mut s = raw_line.trim();
    loop {
        if let Some(rest) = s.strip_prefix('>') {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s
            .strip_prefix("- [ ] ")
            .or_else(|| s.strip_prefix("- [x] "))
            .or_else(|| s.strip_prefix("- [X] "))
            .or_else(|| s.strip_prefix("* [ ] "))
            .or_else(|| s.strip_prefix("* [x] "))
            .or_else(|| s.strip_prefix("* [X] "))
        {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s
            .strip_prefix("- ")
            .or_else(|| s.strip_prefix("* "))
            .or_else(|| s.strip_prefix("+ "))
        {
            s = rest.trim_start();
            continue;
        }
        let digit_count = s.chars().take_while(|c| c.is_ascii_digit()).count();
        if digit_count > 0 {
            let after_digits = &s[digit_count..];
            if let Some(rest) = after_digits
                .strip_prefix(". ")
                .or_else(|| after_digits.strip_prefix(") "))
            {
                s = rest.trim_start();
                continue;
            }
        }
        break;
    }
    s
}

fn is_word_boundary(text: &str, byte_idx: usize) -> bool {
    if byte_idx == 0 || byte_idx >= text.len() {
        return true;
    }
    let prev = text[..byte_idx].chars().next_back();
    let next = text[byte_idx..].chars().next();
    match (prev, next) {
        (Some(p), Some(n)) => {
            let p_word = p.is_alphanumeric() || p == '_';
            let n_word = n.is_alphanumeric() || n == '_';
            !(p_word && n_word)
        }
        _ => true,
    }
}

/// Find the first case-insensitive standalone keyword occurrence in `haystack` starting at `from_idx`.
fn find_keyword_ci(haystack: &str, keyword_upper: &str, from_idx: usize) -> Option<(usize, usize)> {
    let kw_len = keyword_upper.len();
    if from_idx + kw_len > haystack.len() {
        return None;
    }
    for (rel_idx, _) in haystack[from_idx..].char_indices() {
        let start = from_idx + rel_idx;
        let end = start + kw_len;
        if end > haystack.len() || !haystack.is_char_boundary(end) {
            continue;
        }
        if haystack[start..end].eq_ignore_ascii_case(keyword_upper)
            && is_word_boundary(haystack, start)
            && is_word_boundary(haystack, end)
        {
            return Some((start, end));
        }
    }
    None
}

fn strip_leading_keyword_ci<'a>(line: &'a str, keyword_upper: &str) -> Option<&'a str> {
    let kw_len = keyword_upper.len();
    if line.len() <= kw_len || !line.is_char_boundary(kw_len) {
        return None;
    }
    if line[..kw_len].eq_ignore_ascii_case(keyword_upper) && is_word_boundary(line, kw_len) {
        Some(line[kw_len..].trim_start())
    } else {
        None
    }
}

fn split_the_system_shall(clause: &str) -> Option<(String, String, String)> {
    let mut search_from = 0;
    while let Some((the_start, the_end)) = find_keyword_ci(clause, "THE", search_from) {
        if let Some((shall_start, shall_end)) = find_keyword_ci(clause, "SHALL", the_end) {
            let before_the = clause[..the_start]
                .trim()
                .trim_end_matches(',')
                .trim()
                .to_string();
            let system = clause[the_end..shall_start].trim().to_string();
            let response = clause[shall_end..].trim().to_string();
            if !system.is_empty() && !response.is_empty() {
                return Some((before_the, system, response));
            }
        }
        search_from = the_end;
    }
    None
}

fn parse_single_ears_line(cleaned: &str, index: usize) -> Option<EarsRequirement> {
    if let Some(after_when) = strip_leading_keyword_ci(cleaned, "WHEN") {
        let (trigger, system, response) = split_the_system_shall(after_when)?;
        if trigger.is_empty() {
            return None;
        }
        return Some(EarsRequirement {
            index,
            pattern: EarsPattern::EventDriven,
            trigger: Some(trigger),
            system,
            response,
            raw_line: cleaned.to_string(),
        });
    }

    if let Some(after_while) = strip_leading_keyword_ci(cleaned, "WHILE") {
        let (trigger, system, response) = split_the_system_shall(after_while)?;
        if trigger.is_empty() {
            return None;
        }
        return Some(EarsRequirement {
            index,
            pattern: EarsPattern::StateDriven,
            trigger: Some(trigger),
            system,
            response,
            raw_line: cleaned.to_string(),
        });
    }

    if let Some(after_if) = strip_leading_keyword_ci(cleaned, "IF") {
        let (raw_trigger, system, response) = split_the_system_shall(after_if)?;
        let trigger = if let Some((then_start, _)) = find_keyword_ci(&raw_trigger, "THEN", 0) {
            if raw_trigger[then_start + 4..].trim().is_empty() {
                raw_trigger[..then_start].trim().trim_end_matches(',').trim().to_string()
            } else {
                raw_trigger
            }
        } else {
            raw_trigger
        };
        if trigger.is_empty() {
            return None;
        }
        return Some(EarsRequirement {
            index,
            pattern: EarsPattern::UnwantedBehavior,
            trigger: Some(trigger),
            system,
            response,
            raw_line: cleaned.to_string(),
        });
    }

    if let Some(after_where) = strip_leading_keyword_ci(cleaned, "WHERE") {
        let (trigger, system, response) = split_the_system_shall(after_where)?;
        if trigger.is_empty() {
            return None;
        }
        return Some(EarsRequirement {
            index,
            pattern: EarsPattern::OptionalFeature,
            trigger: Some(trigger),
            system,
            response,
            raw_line: cleaned.to_string(),
        });
    }

    if let Some(after_the) = strip_leading_keyword_ci(cleaned, "THE") {
        let (shall_start, shall_end) = find_keyword_ci(after_the, "SHALL", 0)?;
        let system = after_the[..shall_start].trim().to_string();
        let response = after_the[shall_end..].trim().to_string();
        if system.is_empty() || response.is_empty() {
            return None;
        }
        return Some(EarsRequirement {
            index,
            pattern: EarsPattern::Ubiquitous,
            trigger: None,
            system,
            response,
            raw_line: cleaned.to_string(),
        });
    }

    None
}

/// Parse EARS requirement clauses from a Markdown specification while ignoring fenced code blocks (` ``` ` / `~~~`).
pub fn parse_ears_spec_markdown(raw: &str) -> Vec<EarsRequirement> {
    let mut requirements = Vec::new();
    let mut in_fence: Option<&'static str> = None;

    for raw_line in raw.lines() {
        let trimmed_start = raw_line.trim_start();
        if trimmed_start.starts_with("```") {
            match in_fence {
                Some("```") => in_fence = None,
                None => in_fence = Some("```"),
                _ => {}
            }
            continue;
        }
        if trimmed_start.starts_with("~~~") {
            match in_fence {
                Some("~~~") => in_fence = None,
                None => in_fence = Some("~~~"),
                _ => {}
            }
            continue;
        }
        if in_fence.is_some() {
            continue;
        }

        let cleaned = strip_markdown_line_prefix(raw_line);
        if cleaned.is_empty() || cleaned.starts_with('#') {
            continue;
        }

        let next_idx = requirements.len() + 1;
        if let Some(req) = parse_single_ears_line(cleaned, next_idx) {
            requirements.push(req);
        }
    }

    requirements
}

fn yaml_escape_double_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render a clean `PROVISIONAL` ADR Markdown document from parsed EARS requirements.
///
/// The emitted YAML frontmatter strictly contains:
/// - `uid`
/// - `title`
/// - `epistemic_status: PROVISIONAL`
/// - `reversibility: two_way_door`
/// - `valid_from`
/// - optional `path_globs` (when non-empty)
pub fn render_provisional_adr_from_ears(
    spec_title: &str,
    reqs: &[EarsRequirement],
    uid: &str,
    path_globs: &[String],
    now_iso: &str,
) -> String {
    let clean_uid = uid.trim();
    let clean_title = if spec_title.trim().is_empty() {
        format!("EARS Specification {clean_uid}")
    } else {
        spec_title.trim().to_string()
    };
    let clean_now = if now_iso.trim().is_empty() {
        "2026-01-01T00:00:00Z"
    } else {
        now_iso.trim()
    };
    let clean_globs: Vec<String> = path_globs
        .iter()
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty())
        .collect();

    let mut out = String::with_capacity(512 + reqs.len() * 128);
    out.push_str("---\n");
    out.push_str(&format!("uid: {clean_uid}\n"));
    out.push_str(&format!("title: {}\n", yaml_escape_double_quoted(&clean_title)));
    out.push_str("epistemic_status: PROVISIONAL\n");
    out.push_str("reversibility: two_way_door\n");
    out.push_str(&format!("valid_from: {}\n", yaml_escape_double_quoted(clean_now)));
    if !clean_globs.is_empty() {
        out.push_str(&format!("path_globs: [{}]\n", clean_globs.join(", ")));
    }
    out.push_str("---\n\n");

    out.push_str(&format!("# {clean_title}\n\n"));
    if !clean_globs.is_empty() {
        out.push_str(&format!("path_globs: [{}]\n\n", clean_globs.join(", ")));
    }

    out.push_str("## EARS Requirements Checklist\n\n");
    for req in reqs {
        match &req.trigger {
            Some(trig) => {
                out.push_str(&format!(
                    "- [ ] **REQ-{:02}** (`{}` | system: `{}` | trigger: `{}`): {}\n",
                    req.index,
                    req.pattern.as_str(),
                    req.system,
                    trig,
                    req.raw_line
                ));
            }
            None => {
                out.push_str(&format!(
                    "- [ ] **REQ-{:02}** (`{}` | system: `{}`): {}\n",
                    req.index,
                    req.pattern.as_str(),
                    req.system,
                    req.raw_line
                ));
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_five_ears_patterns_and_ignores_fenced_blocks() {
        let md = r#"
# Auth Gateway EARS Spec

- THE auth-gateway SHALL enforce O_NOFOLLOW on all policy files.
- WHEN an expired token is presented, THE auth-gateway SHALL reject the request with 401.
- WHILE maintenance mode is active, THE dispatcher SHALL queue incoming mutations.
- IF a signature mismatch occurs THEN THE verifier SHALL abort with EXIT 78.
- WHERE hardware WebAuthn is enabled, THE reviewer-console SHALL require UV assertion.

```markdown
WHEN inside a fenced block, THE fake-system SHALL be completely ignored.
THE fenced-ubiquitous SHALL also be ignored.
```
"#;
        let reqs = parse_ears_spec_markdown(md);
        assert_eq!(reqs.len(), 5);
        assert_eq!(reqs[0].pattern, EarsPattern::Ubiquitous);
        assert_eq!(reqs[0].trigger, None);
        assert_eq!(reqs[0].system, "auth-gateway");
        assert_eq!(reqs[1].pattern, EarsPattern::EventDriven);
        assert_eq!(
            reqs[1].trigger.as_deref(),
            Some("an expired token is presented")
        );
        assert_eq!(reqs[2].pattern, EarsPattern::StateDriven);
        assert_eq!(reqs[3].pattern, EarsPattern::UnwantedBehavior);
        assert_eq!(
            reqs[3].trigger.as_deref(),
            Some("a signature mismatch occurs")
        );
        assert_eq!(reqs[4].pattern, EarsPattern::OptionalFeature);

        let adr = render_provisional_adr_from_ears(
            "Auth Gateway EARS Spec",
            &reqs,
            "ADR-AUTH-001",
            &["src/auth/**".to_string()],
            "2026-11-19T12:00:00Z",
        );
        assert!(adr.contains("epistemic_status: PROVISIONAL"));
        assert!(adr.contains("reversibility: two_way_door"));
        assert!(adr.contains("path_globs: [src/auth/**]"));
        assert!(!adr.contains("HUMAN_VERIFIED"));
    }
}
