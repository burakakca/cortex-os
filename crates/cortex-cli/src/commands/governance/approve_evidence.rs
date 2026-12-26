//! Lossless pre-PIN review evidence formatting shared by `cortex approve` and interactive
//! `cortex tui` approval (`escape_for_terminal_review`, related verified/constitutional rules,
//! hidden-character counts, and pre-PIN constitutional conflict warning).

#![forbid(unsafe_code)]

use crate::tui::escape_for_terminal_review;
use cortex_core::util::truncate_utf8_word_boundary;
use serde::Deserialize;

const RELATED_CANDIDATES_MAX: usize = 8;
const RELATED_KIND_MAX_CHARS: usize = 40;
const RELATED_TITLE_MAX_CHARS: usize = 160;
const RELATED_RAW_FALLBACK_MAX_CHARS: usize = 300;
const EVIDENCE_REASON_MAX_CHARS: usize = 300;
const EVIDENCE_ACTOR_MAX_CHARS: usize = 120;

#[derive(Deserialize)]
struct DisplayRelatedEntry {
    uid: String,
    title: String,
    cosine: f32,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    mutation_id: Option<String>,
}

fn is_governance_critical_kind(kind: Option<&str>) -> bool {
    kind.map(str::trim).is_some_and(|k| {
        k.eq_ignore_ascii_case("constitutional")
            || k.eq_ignore_ascii_case("adr_unit_conflict")
            || k.eq_ignore_ascii_case("shadow_variant")
            || k.eq_ignore_ascii_case("prior_rejection")
            || k.eq_ignore_ascii_case("prior_deprecation")
            || k.eq_ignore_ascii_case("related_pending")
    })
}

fn is_shadow_variant_kind(kind: Option<&str>) -> bool {
    kind.map(str::trim)
        .is_some_and(|k| k.eq_ignore_ascii_case("shadow_variant"))
}

fn escape_review_truncated(raw: &str, max_chars: usize) -> (String, usize) {
    let (escaped, count) = escape_for_terminal_review(raw);
    (truncate_utf8_word_boundary(&escaped, max_chars), count)
}

fn format_approve_supersedes_context_counted(
    supersedes_uid: Option<&str>,
    related_candidates_json: Option<&str>,
) -> (Vec<String>, usize) {
    let mut lines = Vec::new();
    let mut hidden_total = 0usize;
    if let Some(sup) = supersedes_uid.map(str::trim).filter(|s| !s.is_empty()) {
        let (esc, cnt) = escape_review_truncated(sup, RELATED_TITLE_MAX_CHARS);
        hidden_total += cnt;
        lines.push(format!("  supersedes: {esc}"));
    }
    if let Some(raw) = related_candidates_json
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(candidates) = serde_json::from_str::<Vec<DisplayRelatedEntry>>(raw) {
            if !candidates.is_empty() {
                let (gov_critical, non_critical): (Vec<_>, Vec<_>) = candidates
                    .into_iter()
                    .partition(|c| is_governance_critical_kind(c.kind.as_deref()));
                let omitted_non_critical = non_critical.len().saturating_sub(RELATED_CANDIDATES_MAX);
                let mut verified = Vec::new();
                let mut other_evidence = Vec::new();
                for c in gov_critical
                    .into_iter()
                    .chain(non_critical.into_iter().take(RELATED_CANDIDATES_MAX))
                {
                    let is_shadow_variant = is_shadow_variant_kind(c.kind.as_deref());
                    let kind = c
                        .kind
                        .as_deref()
                        .map(str::trim)
                        .filter(|k| !k.is_empty() && !k.eq_ignore_ascii_case("verified"))
                        .map(|k| {
                            let (esc, cnt) = escape_review_truncated(k, RELATED_KIND_MAX_CHARS);
                            hidden_total += cnt;
                            esc
                        });
                    let (uid, uid_cnt) = escape_review_truncated(&c.uid, RELATED_TITLE_MAX_CHARS);
                    // Render `shadow_variant` untruncated via `escape_for_terminal_review`
                    // (matching `ev.body`) so trailing negations or exceptions are never clipped
                    // prior to PIN confirmation (`ADR-20261219-DF5688` §1).
                    let (title, title_cnt) = if is_shadow_variant {
                        escape_for_terminal_review(&c.title)
                    } else {
                        escape_review_truncated(&c.title, RELATED_TITLE_MAX_CHARS)
                    };
                    hidden_total += uid_cnt + title_cnt;
                    let mut_prefix = c
                        .mutation_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|m| !m.is_empty())
                        .map(|m| {
                            let (esc_m, m_cnt) = escape_review_truncated(m, RELATED_TITLE_MAX_CHARS);
                            hidden_total += m_cnt;
                            format!("mutation={esc_m}, ")
                        })
                        .unwrap_or_default();
                    match kind {
                        None => verified.push(format!(
                            "    - {uid} ({mut_prefix}cos={:.2}): {title}",
                            c.cosine
                        )),
                        Some(k) if k.eq_ignore_ascii_case("adr_unit_conflict") => {
                            let prefix = if mut_prefix.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", mut_prefix.trim_end_matches(", "))
                            };
                            other_evidence.push(format!("    - [{k}] {uid}{prefix}: {title}"));
                        }
                        Some(k) => other_evidence.push(format!(
                            "    - [{k}] {uid} ({mut_prefix}cos={:.2}): {title}",
                            c.cosine
                        )),
                    }
                }
                if !verified.is_empty() {
                    lines.push("  related verified rules:".to_string());
                    lines.extend(verified);
                }
                if !other_evidence.is_empty() {
                    lines.push("  related review evidence:".to_string());
                    lines.extend(other_evidence);
                }
                if omitted_non_critical > 0 {
                    lines.push(format!("    (+{omitted_non_critical} more)"));
                }
            }
        } else {
            let (esc, cnt) = escape_review_truncated(raw, RELATED_RAW_FALLBACK_MAX_CHARS);
            hidden_total += cnt;
            lines.push(format!("  related_candidates_json: {esc}"));
        }
    }
    (lines, hidden_total)
}

pub(crate) fn format_approve_supersedes_context(
    supersedes_uid: Option<&str>,
    related_candidates_json: Option<&str>,
) -> Vec<String> {
    format_approve_supersedes_context_counted(supersedes_uid, related_candidates_json).0
}

/// Extract `<uid>` from an untruncated `reason` string carrying a `constitutional_conflict=<uid>`
/// metadata flag, enforcing a left token boundary and terminating on whitespace or field delimiters.
fn extract_constitutional_conflict_uid(reason: &str) -> Option<&str> {
    const KEY: &str = "constitutional_conflict=";
    let mut offset = 0usize;
    while let Some(rel_idx) = reason[offset..].find(KEY) {
        let key_start = offset + rel_idx;
        let boundary_ok = reason[..key_start]
            .chars()
            .next_back()
            .is_none_or(|prev| prev.is_whitespace() || matches!(prev, '(' | '[' | ',' | ';'));
        let val_start = key_start + KEY.len();
        if boundary_ok {
            let rest = &reason[val_start..];
            let val_len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ']' | ';'))
                .unwrap_or(rest.len());
            let candidate = &rest[..val_len];
            if !candidate.is_empty() {
                return Some(candidate);
            }
        }
        offset = val_start;
    }
    None
}

/// Everything a human needs to judge a pending mutation before confirming it on `/dev/tty`.
pub(crate) struct ApproveReviewEvidence<'a> {
    pub mutation_id: &'a str,
    pub requested_action: &'a str,
    pub status: &'a str,
    pub actor: &'a str,
    pub reason: &'a str,
    pub target_namespace: &'a str,
    pub target_uid: &'a str,
    pub target_rev_seq: i64,
    pub epistemic_status: &'a str,
    pub stage_status: &'a str,
    pub reversibility: &'a str,
    pub sensitivity: &'a str,
    pub approval_sensitivity: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub supersedes_uid: Option<&'a str>,
    pub supersedes_title: Option<&'a str>,
    pub related_candidates_json: Option<&'a str>,
}

/// Render the review evidence block shown on `/dev/tty` before the approval PIN prompt.
///
/// Every untrusted field passes through lossless [`escape_for_terminal_review`] so escape
/// sequences (`ESC _`, `ESC ]`, C1 controls, CSI) can neither execute nor silently erase trailing
/// payload text, and every control/bidi/invisible character is shown as `<U+XXXX>` with a warning.
/// The title and body are rendered in full and last, directly above the PIN prompt, so nothing
/// that becomes verified is hidden or scrolled away.
pub(crate) fn format_approve_review_evidence(ev: &ApproveReviewEvidence<'_>) -> Vec<String> {
    let (mut_id, c0) = escape_for_terminal_review(ev.mutation_id);
    let (action, c1) = escape_for_terminal_review(ev.requested_action);
    let (status, c2) = escape_for_terminal_review(ev.status);
    let (actor, c3) = escape_review_truncated(ev.actor, EVIDENCE_ACTOR_MAX_CHARS);
    let (reason, c4) = escape_review_truncated(ev.reason, EVIDENCE_REASON_MAX_CHARS);
    let (target_uid, c5) = escape_for_terminal_review(ev.target_uid);
    let (target_ns, c6) = escape_for_terminal_review(ev.target_namespace);
    let (epistemic, c7) = escape_for_terminal_review(ev.epistemic_status);
    let (stage, c8) = escape_for_terminal_review(ev.stage_status);
    let (reversibility, c9) = escape_for_terminal_review(ev.reversibility);
    let (cur_sens, c10) = escape_for_terminal_review(ev.sensitivity);
    let (new_sens, c11) = escape_for_terminal_review(ev.approval_sensitivity);

    let mut meta_hidden = c0 + c1 + c2 + c3 + c4 + c5 + c6 + c7 + c8 + c9 + c10 + c11;

    let effect_line = if ev.status == "APPROVED" {
        format!("  effect: idempotent replay (already APPROVED; sensitivity remains {cur_sens})")
    } else {
        match ev.requested_action {
            "PROMOTE_TEACH_RULE" => format!(
                "  effect: epistemic {epistemic} -> HUMAN_VERIFIED | sensitivity: {cur_sens} now -> {new_sens} after approval"
            ),
            "DEPRECATE" => {
                format!("  effect: stage_status {stage} -> DEPRECATED (sensitivity unchanged: {cur_sens})")
            }
            "ARCHIVE" => {
                format!("  effect: stage_status {stage} -> ARCHIVED (sensitivity unchanged: {cur_sens})")
            }
            _ => format!("  effect: {action} (sensitivity: {cur_sens})"),
        }
    };

    let mut lines = vec![
        "---- Review before approving ----".to_string(),
        format!("  mutation: {mut_id} | action: {action} | status: {status}"),
        format!("  requested by: {actor}"),
        format!("  reason: {reason}"),
        format!(
            "  target: {target_uid} (rev {}) in {target_ns} | {epistemic} / {stage} | {reversibility}",
            ev.target_rev_seq,
        ),
        effect_line,
    ];
    let (rel_lines, rel_hidden) = format_approve_supersedes_context_counted(
        ev.supersedes_uid,
        ev.related_candidates_json,
    );
    meta_hidden += rel_hidden;
    lines.extend(rel_lines);

    if let Some(sup_title) = ev.supersedes_title {
        let (esc, cnt) = escape_review_truncated(sup_title, RELATED_TITLE_MAX_CHARS);
        meta_hidden += cnt;
        lines.push(format!("  superseded rule title: {esc}"));
    }

    if ev.requested_action == "PROMOTE_TEACH_RULE"
        && let Some(const_uid) = extract_constitutional_conflict_uid(ev.reason)
    {
        // `c4` already ran `escape_for_terminal_review` over the full untruncated `ev.reason`,
        // so any hidden chars inside the subslice `const_uid` are already folded into `meta_hidden`.
        let (esc_uid, uid_hidden) = escape_review_truncated(const_uid, RELATED_TITLE_MAX_CHARS);
        debug_assert!(uid_hidden <= c4);
        lines.push(format!(
            "  WARNING: Approving creates a HUMAN_VERIFIED rule near constitutional `{esc_uid}`. Constitutional changes require the ADR / MODIFY_CONSTITUTIONAL flow."
        ));
    }

    if ev.requested_action == "PROMOTE_TEACH_RULE"
        && let Some(raw_rel) = ev.related_candidates_json.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(entries) = serde_json::from_str::<Vec<DisplayRelatedEntry>>(raw_rel)
    {
        let mut unit_uids = Vec::new();
        for e in entries {
            if e.kind
                .as_deref()
                .is_some_and(|k| k.trim().eq_ignore_ascii_case("adr_unit_conflict"))
            {
                let (u_esc, cnt) = escape_review_truncated(&e.uid, RELATED_TITLE_MAX_CHARS);
                meta_hidden += cnt;
                unit_uids.push(u_esc);
            }
        }
        if !unit_uids.is_empty() {
            lines.push(format!(
                "  WARNING: This rule conflicts on physical units with active verified ADR(s): {}. Verify intentional override or update the ADR before approving.",
                unit_uids.join(", ")
            ));
        }
    }

    let (title_visible, title_hidden) = escape_for_terminal_review(ev.title);
    let (body_visible, body_hidden) = escape_for_terminal_review(ev.body);
    let title_body_hidden = title_hidden + body_hidden;
    match (title_body_hidden, meta_hidden) {
        (0, 0) => {}
        (tb, 0) => lines.push(format!(
            "  WARNING: {tb} control/invisible character(s) found in title/body below (shown as <U+XXXX>); verify no hidden instructions are present"
        )),
        (0, m) => lines.push(format!(
            "  WARNING: {m} control/invisible character(s) found in metadata above (shown as <U+XXXX>; metadata may be truncated); verify no hidden instructions are present"
        )),
        (tb, m) => lines.push(format!(
            "  WARNING: {} control/invisible character(s) found ({tb} in title/body below, {m} in metadata above; shown as <U+XXXX>; metadata may be truncated); verify no hidden instructions are present",
            tb + m
        )),
    }
    lines.push(format!("  title: {title_visible}"));
    lines.push(format!("  body: {body_visible}"));
    lines.push(crate::fmt::REVIEW_CLOSING_FENCE.to_string());
    lines.push("---------------------------------".to_string());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approve_evidence_renders_cap_exempt_adr_unit_conflict_warning_and_counts_hidden() {
        let rel = serde_json::json!([
            {
                "uid": "ADR-UNIT-1",
                "title": "Gateway timeout 5000ms",
                "cosine": 0.0,
                "kind": "adr_unit_conflict"
            },
            {
                "uid": "ADR-UNIT-\u{202E}2",
                "title": "Hidden bidi in UID",
                "cosine": 0.0,
                "kind": "adr_unit_conflict"
            },
            {
                "uid": "RULE-V1",
                "title": "Verified neighbor 1",
                "cosine": 0.91
            }
        ])
        .to_string();

        let lines = format_approve_review_evidence(&ApproveReviewEvidence {
            mutation_id: "HITL-1",
            requested_action: "PROMOTE_TEACH_RULE",
            status: "PENDING",
            actor: "agent",
            reason: "staged via cortex_teach_rule",
            target_uid: "RULE-NEW",
            target_namespace: "ws:test",
            target_rev_seq: 1,
            epistemic_status: "PROVISIONAL",
            stage_status: "ACTIVE",
            reversibility: "one_way_door",
            sensitivity: "local_only",
            approval_sensitivity: "shareable",
            title: "Use 12000ms timeout",
            body: "Set checkout gateway timeout to 12000ms.",
            supersedes_uid: None,
            supersedes_title: None,
            related_candidates_json: Some(&rel),
        });
        let joined = lines.join("\n");
        assert!(joined.contains("[adr_unit_conflict] ADR-UNIT-1"));
        assert!(!joined.contains("cos=0.00"));
        assert!(joined.contains("WARNING: This rule conflicts on physical units with active verified ADR(s): ADR-UNIT-1, ADR-UNIT-<U+202E>2"));
        assert!(joined.contains("control/invisible character(s) found in metadata above"));
        assert!(joined.contains("RULE-V1 (cos=0.91)"));
    }
}
