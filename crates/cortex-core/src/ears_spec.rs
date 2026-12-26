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
//!    strictly emitted as `epistemic_status: PROVISIONAL` with configurable `reversibility`
//!    (`two_way_door` by default; `one_way_door` when escalated via an on-disk workspace
//!    constitution) and align with `adr_registry::lint_adr_markdown` (`0` errors, `0` warnings).

#![forbid(unsafe_code)]

use crate::exocortex::Constitution;
use crate::exocortex_cognitive::{match_guardian_watch_domains, rank_axioms_with_overlap};
use crate::retrieval::fts_filter::query_explicitly_mentions_uid;
use crate::schema::{Reversibility, Sensitivity};
use crate::yaml_lite::format_canonical_inline_yaml_list_header;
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
                raw_trigger[..then_start]
                    .trim()
                    .trim_end_matches(',')
                    .trim()
                    .to_string()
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

/// Infer ADR [`Reversibility`] against an **on-disk** workspace [`Constitution`] (`DF-314-33`):
/// escalates to [`Reversibility::OneWayDoor`] when the EARS specification explicitly references
/// a `one_way_door` axiom ID (on strict UID token boundaries) or matches a `one_way_door` axiom
/// or `STRICT` `guardian_watch` boundary via [`crate::exocortex_cognitive`]; otherwise returns
/// [`Reversibility::TwoWayDoor`].
pub fn infer_ears_reversibility_from_constitution(
    spec_title: &str,
    reqs: &[EarsRequirement],
    constitution: &Constitution,
) -> Reversibility {
    let mut combined = String::with_capacity(spec_title.len() + reqs.len() * 96);
    combined.push_str(spec_title);
    for req in reqs {
        combined.push('\n');
        if let Some(trigger) = &req.trigger {
            combined.push_str(trigger);
            combined.push(' ');
        }
        combined.push_str(&req.system);
        combined.push(' ');
        combined.push_str(&req.response);
    }
    if combined.trim().is_empty() {
        return Reversibility::TwoWayDoor;
    }

    if constitution.axioms.iter().any(|ax| {
        ax.reversibility == Reversibility::OneWayDoor
            && query_explicitly_mentions_uid(&combined, &ax.id)
    }) {
        return Reversibility::OneWayDoor;
    }

    if rank_axioms_with_overlap(constitution, &combined, None)
        .into_iter()
        .any(|(hits, _, ax)| hits > 0 && ax.reversibility == Reversibility::OneWayDoor)
    {
        return Reversibility::OneWayDoor;
    }

    if match_guardian_watch_domains(constitution, &combined, None)
        .into_iter()
        .any(|(_, _, gw)| gw.sensitivity.trim().eq_ignore_ascii_case("STRICT"))
    {
        return Reversibility::OneWayDoor;
    }

    Reversibility::TwoWayDoor
}

/// Render a clean `PROVISIONAL` ADR Markdown document from parsed EARS requirements with an
/// explicit [`Reversibility`] classification (`DF-314-33`).
///
/// The emitted YAML frontmatter strictly contains:
/// - `uid`
/// - `title`
/// - `epistemic_status: PROVISIONAL`
/// - `reversibility: two_way_door` or `one_way_door`
/// - `sensitivity: local_only`, `shareable`, or `public`
/// - `valid_from`
/// - optional YAML-quoted `path_globs` (when non-empty; not duplicated in body prose)
///
/// Emits all recommended sections (`## Context`, `## Decision`, `## Alternatives Considered`,
/// `## Consequences`, plus `## Steelman Coverage` for `Reversibility::OneWayDoor`) and renders
/// EARS requirements as plain bullets (`- **REQ-01** ...`, zero `- [ ]` checkboxes) so output
/// passes `adr_registry::lint_adr_markdown` with `0` errors and `0` warnings even at `>= 8` reqs.
pub fn render_provisional_adr_from_ears_with_options(
    spec_title: &str,
    reqs: &[EarsRequirement],
    uid: &str,
    path_globs: &[String],
    now_iso: &str,
    reversibility: Reversibility,
    sensitivity: Sensitivity,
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
        .map(|g| {
            g.chars()
                .filter(|c| !c.is_ascii_control())
                .collect::<String>()
                .trim()
                .to_string()
        })
        .filter(|g| !g.is_empty())
        .collect();

    let mut out = String::with_capacity(1024 + reqs.len() * 128);
    out.push_str("---\n");
    out.push_str(&format!("uid: {clean_uid}\n"));
    out.push_str(&format!(
        "title: {}\n",
        yaml_escape_double_quoted(&clean_title)
    ));
    out.push_str("epistemic_status: PROVISIONAL\n");
    out.push_str(&format!("reversibility: {}\n", reversibility.as_str()));
    out.push_str(&format!("sensitivity: {}\n", sensitivity.as_str()));
    out.push_str(&format!(
        "valid_from: {}\n",
        yaml_escape_double_quoted(clean_now)
    ));
    if let Some(globs_line) =
        format_canonical_inline_yaml_list_header("path_globs", &clean_globs, false)
    {
        out.push_str(&globs_line);
        out.push('\n');
    }
    out.push_str("---\n\n");

    out.push_str(&format!("# {clean_title}\n\n"));

    out.push_str("## Context\n\n");
    out.push_str(&format!(
        "Generated from an EARS (Easy Approach to Requirements Syntax) specification containing {} requirement clause(s) staged for architectural review and approval.\n\n",
        reqs.len()
    ));

    out.push_str("## Decision\n\n");
    out.push_str(&format!(
        "Adopt the following EARS requirements for `{clean_title}`:\n\n"
    ));
    for req in reqs {
        match &req.trigger {
            Some(trig) => {
                out.push_str(&format!(
                    "- **REQ-{:02}** (`{}` | system: `{}` | trigger: `{}`): {}\n",
                    req.index,
                    req.pattern.as_str(),
                    req.system,
                    trig,
                    req.raw_line
                ));
            }
            None => {
                out.push_str(&format!(
                    "- **REQ-{:02}** (`{}` | system: `{}`): {}\n",
                    req.index,
                    req.pattern.as_str(),
                    req.system,
                    req.raw_line
                ));
            }
        }
    }

    out.push_str("\n## Alternatives Considered\n\n");
    out.push_str(
        "- Deferring requirement enforcement to ad-hoc code review without an explicit ADR contract (rejected: drifts from versioned repository governance).\n",
    );

    out.push_str("\n## Consequences\n\n");
    out.push_str(
        "- Requirements remain quarantined in `PROVISIONAL` status until reviewed and sealed through the repository approval workflow.\n",
    );
    out.push_str(
        "- Downstream verification and path-scoped recall bind to the declared `path_globs` scope when present.\n",
    );

    if reversibility == Reversibility::OneWayDoor {
        out.push_str("\n## Steelman Coverage\n\n");
        out.push_str(
            "- Reversibility is classified as `one_way_door`; run `cortex_steelman_challenge`, address all blind spots, and record explicit rationale before approval.\n",
        );
    }

    out
}

/// Render a `PROVISIONAL` ADR Markdown document from parsed EARS requirements with explicit
/// `reversibility` and fail-closed `sensitivity: local_only`.
pub fn render_provisional_adr_from_ears_with_reversibility(
    spec_title: &str,
    reqs: &[EarsRequirement],
    uid: &str,
    path_globs: &[String],
    now_iso: &str,
    reversibility: Reversibility,
) -> String {
    render_provisional_adr_from_ears_with_options(
        spec_title,
        reqs,
        uid,
        path_globs,
        now_iso,
        reversibility,
        Sensitivity::LocalOnly,
    )
}

/// Render a clean `PROVISIONAL` ADR Markdown document from parsed EARS requirements with default
/// `reversibility: two_way_door`.
pub fn render_provisional_adr_from_ears(
    spec_title: &str,
    reqs: &[EarsRequirement],
    uid: &str,
    path_globs: &[String],
    now_iso: &str,
) -> String {
    render_provisional_adr_from_ears_with_reversibility(
        spec_title,
        reqs,
        uid,
        path_globs,
        now_iso,
        Reversibility::TwoWayDoor,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr_registry::lint_adr_markdown;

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
        assert!(adr.contains("sensitivity: local_only"));
        assert!(adr.contains("path_globs: [\"src/auth/**\"]"));
        assert_eq!(adr.matches("path_globs:").count(), 1);
        assert!(!adr.contains("HUMAN_VERIFIED"));
    }

    #[test]
    fn df31433_rendered_ears_adr_passes_lint_with_zero_errors_and_zero_warnings_at_8_plus_reqs() {
        let md = r#"
# Distributed Ledger Transport Spec

- THE ledger-node SHALL validate every inbound frame signature before buffering.
- WHEN a peer handshake starts, THE ledger-node SHALL enforce mutual TLS certificates.
- WHILE snapshot compaction is running, THE storage-engine SHALL serve reads from the previous generation.
- IF a checksum mismatch is detected THEN THE storage-engine SHALL abort recovery with an integrity error.
- WHERE multi-region replication is enabled, THE coordinator SHALL assign deterministic sequence numbers.
- THE ledger-node SHALL bound outbound retry queues to 256 pending messages.
- WHEN a lease expires, THE coordinator SHALL revoke write ownership immediately.
- IF a client omits an idempotency key THEN THE gateway SHALL reject the mutation with 400.
- WHILE graceful shutdown is active, THE dispatcher SHALL drain in-flight commits within 10 seconds.
- THE audit-writer SHALL flush fsync barriers before acknowledging state transitions.
"#;
        let reqs = parse_ears_spec_markdown(md);
        assert_eq!(
            reqs.len(),
            10,
            "expected >= 8 requirements to stress bloat check"
        );

        let two_way = render_provisional_adr_from_ears(
            "Distributed Ledger Transport Spec",
            &reqs,
            "ADR-LEDGER-010",
            &["crates/ledger/**".to_string()],
            "2026-12-06T12:00:00Z",
        );
        assert!(
            !two_way.contains("- [ ] "),
            "must render plain bullets, not task checkboxes"
        );
        assert!(two_way.contains("- **REQ-01**"));
        assert!(two_way.contains("- **REQ-10**"));
        assert!(!two_way.contains("## Steelman Coverage"));
        let report_two = lint_adr_markdown(&two_way, "docs/adr/ADR-LEDGER-010.md");
        assert!(
            report_two.ok,
            "two_way_door EARS ADR must pass lint: {:?}",
            report_two.findings
        );
        assert!(
            report_two.findings.is_empty(),
            "two_way_door EARS ADR must have 0 warnings at >= 8 reqs: {:?}",
            report_two.findings
        );

        let one_way = render_provisional_adr_from_ears_with_reversibility(
            "Distributed Ledger Transport Spec",
            &reqs,
            "ADR-LEDGER-010",
            &["crates/ledger/**".to_string()],
            "2026-12-06T12:00:00Z",
            Reversibility::OneWayDoor,
        );
        assert!(one_way.contains("reversibility: one_way_door"));
        assert!(one_way.contains("## Steelman Coverage"));
        assert!(!one_way.contains("HUMAN_VERIFIED"));
        let report_one = lint_adr_markdown(&one_way, "docs/adr/ADR-LEDGER-010.md");
        assert!(
            report_one.ok,
            "one_way_door EARS ADR must pass lint: {:?}",
            report_one.findings
        );
        assert!(
            report_one.findings.is_empty(),
            "one_way_door EARS ADR must have 0 warnings at >= 8 reqs: {:?}",
            report_one.findings
        );
    }

    #[test]
    fn df31433_infer_ears_reversibility_escalates_on_one_way_axiom_or_strict_guardian_only() {
        let constitution = Constitution::default_profile();

        let sql_reqs = parse_ears_spec_markdown(
            "# Payment Auth SQL Guard\n- THE payment-service SHALL forbid raw SQL concatenation at auth boundaries.\n",
        );
        assert_eq!(
            infer_ears_reversibility_from_constitution(
                "Payment Auth SQL Guard",
                &sql_reqs,
                &constitution
            ),
            Reversibility::OneWayDoor
        );

        let guardian_reqs = parse_ears_spec_markdown(
            "# Cryptographic Compliance Pipeline\n- THE vault-service SHALL enforce multi-tenant data privacy across cryptographic keys.\n",
        );
        assert_eq!(
            infer_ears_reversibility_from_constitution(
                "Cryptographic Compliance Pipeline",
                &guardian_reqs,
                &constitution
            ),
            Reversibility::OneWayDoor
        );

        let ui_reqs = parse_ears_spec_markdown(
            "# Button Hover Theme\n- WHEN hovered, THE palette-widget SHALL render cobalt borders.\n",
        );
        assert_eq!(
            infer_ears_reversibility_from_constitution(
                "Button Hover Theme",
                &ui_reqs,
                &constitution
            ),
            Reversibility::TwoWayDoor
        );

        // Benign two_way_door specs sharing generic words (`read`+`verified`+`context`,
        // `enforce`+`explicit`+`string`) MUST NOT falsely escalate to OneWayDoor.
        for (title, md) in [
            (
                "Parser Context Spec",
                "# Parser Context Spec\n- THE parser SHALL read verified context.\n",
            ),
            (
                "String Escaper Spec",
                "# String Escaper Spec\n- THE formatter SHALL enforce explicit string escaping.\n",
            ),
        ] {
            let benign_reqs = parse_ears_spec_markdown(md);
            assert_eq!(
                infer_ears_reversibility_from_constitution(title, &benign_reqs, &constitution),
                Reversibility::TwoWayDoor,
                "benign spec `{title}` must remain two_way_door"
            );
        }

        // Inflected domain match (`timeout` -> `timeouts` + `isolation`) escalates cleanly.
        let timeout_reqs = parse_ears_spec_markdown(
            "# Gateway Resilience\n- THE gateway SHALL enforce explicit timeout and fault isolation.\n",
        );
        assert_eq!(
            infer_ears_reversibility_from_constitution(
                "Gateway Resilience",
                &timeout_reqs,
                &constitution
            ),
            Reversibility::OneWayDoor
        );

        // Exact UID boundary matching: `AX-01` must NOT match `AX-01-beta`, while exact `AX-01` does.
        let mut c_uid = constitution.clone();
        c_uid.axioms = vec![crate::exocortex::ConstitutionAxiom {
            id: "AX-01".to_string(),
            statement: "Preserve hardware HSM key escrow quorum.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            weight: 0.95,
            review_horizon_days: 180,
        }];
        c_uid.expertise_map.guardian_watch.clear();

        let beta_reqs = parse_ears_spec_markdown(
            "# Beta Experiment\n- THE ui-shell SHALL tag telemetry events with AX-01-beta.\n",
        );
        assert_eq!(
            infer_ears_reversibility_from_constitution("Beta Experiment", &beta_reqs, &c_uid),
            Reversibility::TwoWayDoor,
            "AX-01 must not prefix-match AX-01-beta"
        );

        let exact_uid_reqs = parse_ears_spec_markdown(
            "# Release Audit\n- THE cli SHALL check compliance with AX-01 before release.\n",
        );
        assert_eq!(
            infer_ears_reversibility_from_constitution("Release Audit", &exact_uid_reqs, &c_uid),
            Reversibility::OneWayDoor,
            "exact AX-01 reference must escalate to one_way_door"
        );
    }
}
