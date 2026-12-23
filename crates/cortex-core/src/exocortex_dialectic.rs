//! Evidence-populated bi-directional Steelman dialectic, `revocation_kind` differentiation,
//! and bounded epistemic-signal rendering (`ADR-20261223-4A6AF8`).
//!
//! Emits premise-questioning framing strictly when concrete non-empty signals exist on a
//! matched active ADR (`review_due`, `contest_status == "contested"`, `assumptions`, `revisit_if`,
//! `amended_by`, or bounded codebase drift bullets) so uncontested/fresh matches remain crisp
//! and boilerplate overlap stays strictly bounded.

#![forbid(unsafe_code)]

use crate::adr_health::steelman_drift::SteelmanDriftReport;
use crate::bpe_budget::{distill_stage2_body_bytes, truncate_utf8_word_boundary_ellipsis};
use crate::exocortex::{ConstitutionAxiom, GuardianWatchEntry};
use crate::exocortex_cognitive::{BlindSpotDimension, format_steelman_summary_snippet};
use crate::exocortex_steelman_draft::{ValidatedDraftAdr, sanitize_single_line_label};
use crate::rcu::ActiveSnapshot;
use crate::retrieval::{RecallNodeHit, RevokedDecisionHit};
use crate::schema::Reversibility;

const MAX_ASSUMPTIONS_PER_HIT: usize = 2;
const MAX_REVISIT_IF_PER_HIT: usize = 2;
const MAX_SIGNAL_ITEM_CHARS: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationFraming {
    /// Production failure or security veto (`failed_in_production`, `vetoed_security`).
    FailurePrecedent,
    /// Planned evolution or out-of-scope retirement (`superseded_by_evolution`, `out_of_scope`,
    /// or `None` when `superseded_by.is_some()`).
    ArchitecturalEvolution,
    /// Historical revocation without a failure/evolution classification or replacement pointer.
    HistoricalRevocation,
}

/// Classify a revoked precedent into failure mode, architectural evolution, or neutral history.
pub fn classify_revocation_framing(rev: &RevokedDecisionHit) -> RevocationFraming {
    match rev.revocation_kind.as_deref().map(str::trim) {
        Some("failed_in_production") | Some("vetoed_security") => {
            RevocationFraming::FailurePrecedent
        }
        Some("superseded_by_evolution") | Some("out_of_scope") => {
            RevocationFraming::ArchitecturalEvolution
        }
        _ if rev
            .superseded_by
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty()) =>
        {
            RevocationFraming::ArchitecturalEvolution
        }
        _ => RevocationFraming::HistoricalRevocation,
    }
}

/// Canonical `revocation_kind` display tag preserved on `SteelmanResponse.prior_failures`.
pub fn revocation_kind_display_tag(rev: &RevokedDecisionHit) -> &str {
    if let Some(kind) = rev
        .revocation_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return kind;
    }
    if rev
        .superseded_by
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        "superseded"
    } else {
        "revoked"
    }
}

/// Format one `SteelmanResponse.prior_failures` entry preserving `[<revocation_kind>]` and
/// optional `(superseded by <UID>)` cleanly across both daemon and offline responses.
pub fn format_prior_failure_entry(rev: &RevokedDecisionHit) -> String {
    let tag = revocation_kind_display_tag(rev);
    let sup_suffix = rev
        .superseded_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" (superseded by {s})"))
        .unwrap_or_default();
    let snippet = truncate_utf8_word_boundary_ellipsis(&rev.body, 220);
    format!("[{}] [{tag}] {}{sup_suffix}: {snippet}", rev.uid, rev.title)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HitEpistemicSignals {
    pub assumptions: Vec<String>,
    pub revisit_if: Vec<String>,
    pub drift_tags: Vec<String>,
}

impl HitEpistemicSignals {
    pub fn has_challengeable_signals(&self, hit: &RecallNodeHit) -> bool {
        hit.review_due
            || hit.contest_status.as_deref() == Some("contested")
            || !hit.amended_by.is_empty()
            || !hit.conflicts_with.is_empty()
            || !self.assumptions.is_empty()
            || !self.revisit_if.is_empty()
            || !self.drift_tags.is_empty()
    }

    pub fn concrete_signal_labels(&self, hit: &RecallNodeHit) -> Vec<String> {
        let mut labels = Vec::new();
        if hit.contest_status.as_deref() == Some("contested") {
            labels.push("CONTESTED".to_string());
        }
        if !hit.conflicts_with.is_empty() {
            labels.push("conflicts_with".to_string());
        }
        if hit.review_due {
            labels.push("REVIEW_DUE".to_string());
        }
        for dt in &self.drift_tags {
            labels.push(dt.clone());
        }
        if !hit.amended_by.is_empty() {
            labels.push("amended_by".to_string());
        }
        if !self.assumptions.is_empty() {
            labels.push("declared assumptions".to_string());
        }
        if !self.revisit_if.is_empty() {
            labels.push("revisit_if triggers".to_string());
        }
        labels
    }
}

/// Extract bounded, sanitized `assumptions`, `revisit_if`, and drift tags for `hit` directly
/// from the live RCU snapshot (`< 1 ms`, zero disk I/O).
pub fn extract_hit_epistemic_signals(
    snap: &ActiveSnapshot,
    hit: &RecallNodeHit,
    drift_opt: Option<&SteelmanDriftReport>,
) -> HitEpistemicSignals {
    let mut signals = HitEpistemicSignals::default();
    if let Some(meta) = snap.epistemic_meta_for(&hit.namespace, &hit.uid) {
        signals.assumptions = meta
            .assumptions
            .iter()
            .filter_map(|s| {
                let c = sanitize_single_line_label(s, MAX_SIGNAL_ITEM_CHARS);
                (!c.is_empty()).then_some(c)
            })
            .take(MAX_ASSUMPTIONS_PER_HIT)
            .collect();
        signals.revisit_if = meta
            .revisit_if
            .iter()
            .filter_map(|s| {
                let c = sanitize_single_line_label(s, MAX_SIGNAL_ITEM_CHARS);
                (!c.is_empty()).then_some(c)
            })
            .take(MAX_REVISIT_IF_PER_HIT)
            .collect();
    }
    if let Some(drift) = drift_opt
        && let Some(sum) = drift.by_uid.get(&hit.uid)
    {
        signals.drift_tags = sum.signal_tags.clone();
    }
    signals
}

/// Render a compact query-guided active-ADR brief with concrete non-empty epistemic signals only.
pub fn format_hit_brief_with_signals(
    h: &RecallNodeHit,
    query: &str,
    signals: &HitEpistemicSignals,
) -> String {
    let snippet = distill_stage2_body_bytes(&h.body, 260, query);
    let mut tags = String::new();
    if let Some(lr_ymd) = h
        .last_reviewed_at
        .as_deref()
        .and_then(crate::util::extract_iso_ymd_date)
    {
        tags.push_str(&format!(" [last_reviewed={lr_ymd}]"));
    }
    if h.contest_status.as_deref() == Some("contested") {
        tags.push_str(" [CONTESTED]");
    }
    if h.review_due {
        let anchor_ymd = h
            .last_reviewed_at
            .as_deref()
            .and_then(crate::util::extract_iso_ymd_date)
            .map(|ymd| format!("last_reviewed={ymd}"))
            .or_else(|| {
                crate::util::extract_iso_ymd_date(&h.valid_from)
                    .map(|ymd| format!("valid_from={ymd}"))
            });
        match anchor_ymd {
            Some(a) => tags.push_str(&format!(" [REVIEW_DUE; {a}]")),
            None => tags.push_str(" [REVIEW_DUE]"),
        }
    }
    if !h.amended_by.is_empty() {
        let joined: Vec<&str> = h.amended_by.iter().take(2).map(String::as_str).collect();
        let clean = sanitize_single_line_label(&joined.join("; "), 120);
        if !clean.is_empty() {
            tags.push_str(&format!(" [amended_by={clean}]"));
        }
    }
    if !h.conflicts_with.is_empty() {
        let cf = crate::rcu::format_conflicts_with_attr_xml_escaped(
            &h.conflicts_with,
            crate::rcu::MAX_CONFLICTS_WITH_ATTR_BYTES,
        );
        if !cf.is_empty() {
            tags.push_str(&format!(" [conflicts_with={cf}]"));
        }
    }
    let mut extra_parts: Vec<String> = Vec::new();
    if !signals.assumptions.is_empty() {
        extra_parts.push(format!("assumptions: {}", signals.assumptions.join("; ")));
    }
    if !signals.revisit_if.is_empty() {
        extra_parts.push(format!("revisit_if: {}", signals.revisit_if.join("; ")));
    }
    if !signals.drift_tags.is_empty() {
        extra_parts.push(format!("drift: {}", signals.drift_tags.join(", ")));
    }
    let extra = if extra_parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", extra_parts.join(" | "))
    };
    format!("[{}] {}{}: {}{}", h.uid, h.title, tags, snippet, extra)
}

fn active_adr_question(
    hit: &RecallNodeHit,
    signals: &HitEpistemicSignals,
    slot_role: &str,
) -> (String, String) {
    if signals.has_challengeable_signals(hit) {
        let labels = signals.concrete_signal_labels(hit);
        (
            format!("Bi-Directional Premise Check ({})", hit.uid),
            format!(
                "Should this proposal uphold [{}] ({}) or challenge its premises given {}?",
                hit.uid,
                hit.title,
                labels.join(", ")
            ),
        )
    } else {
        match slot_role {
            "primary" => (
                format!("Active Record Alignment ({})", hit.uid),
                format!(
                    "Does this proposal preserve every normative constraint established in [{}] ({})?",
                    hit.uid, hit.title
                ),
            ),
            "boundary" => (
                format!("Precedent Boundary ({})", hit.uid),
                format!(
                    "What coupling or invariant conflict with [{}] ({}) needs an explicit compatibility check?",
                    hit.uid, hit.title
                ),
            ),
            _ => (
                format!("Secondary Precedent ({})", hit.uid),
                format!(
                    "What additional invariant from [{}] ({}) must be proven compatible before merge?",
                    hit.uid, hit.title
                ),
            ),
        }
    }
}

/// Assemble an evidence-grounded counter-thesis citing up to 2 matched active ADRs,
/// sanitized `[untrusted draft]` label when present, and `revocation_kind`-aware revoked context.
#[allow(clippy::too_many_arguments)]
pub fn build_bidirectional_counter_thesis(
    decision_summary: &str,
    effective_reversibility: Reversibility,
    draft_opt: Option<&ValidatedDraftAdr>,
    matched_axioms: &[(Vec<String>, ConstitutionAxiom)],
    active_hits: &[(&RecallNodeHit, HitEpistemicSignals)],
    matched_revoked: Option<&RevokedDecisionHit>,
    query_for_brief: &str,
) -> String {
    let summary_snippet = format_steelman_summary_snippet(
        decision_summary,
        crate::exocortex_cognitive::MAX_STEELMAN_SUMMARY_SNIPPET_CHARS,
    );
    let mut counter_parts: Vec<String> = vec![match draft_opt {
        Some(draft) => format!(
            "Proceeding with `{summary_snippet}` ({rev}; {}):",
            draft.untrusted_display_label(),
            rev = effective_reversibility.as_str(),
        ),
        None => format!(
            "Proceeding with `{summary_snippet}` ({rev}):",
            rev = effective_reversibility.as_str(),
        ),
    }];
    if let Some((overlap, ax)) = matched_axioms.first() {
        let ax_snippet = truncate_utf8_word_boundary_ellipsis(&ax.statement, 140);
        counter_parts.push(format!(
            "Direct tension with constitutional axiom [{}] (matched: {}; weight={:.2}): \"{}\".",
            ax.id,
            overlap.join(", "),
            ax.weight,
            ax_snippet
        ));
    }
    if let Some((hit, sigs)) = active_hits.first() {
        counter_parts.push(format!(
            "Matched verified record: {}.",
            format_hit_brief_with_signals(hit, query_for_brief, sigs)
        ));
    }
    if let Some((hit2, sigs2)) = active_hits.get(1) {
        counter_parts.push(format!(
            "Additional verified record: {}.",
            format_hit_brief_with_signals(hit2, query_for_brief, sigs2)
        ));
    }
    if let Some(rev) = matched_revoked {
        let kind_note = rev
            .revocation_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|k| format!(" [{k}]"))
            .unwrap_or_default();
        let sup_note = rev
            .superseded_by
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!(" (superseded by {s})"))
            .unwrap_or_default();
        let prefix = match classify_revocation_framing(rev) {
            RevocationFraming::FailurePrecedent => "Matched revoked failure precedent",
            RevocationFraming::ArchitecturalEvolution => "Matched superseded architectural context",
            RevocationFraming::HistoricalRevocation => "Matched historical revoked precedent",
        };
        counter_parts.push(format!(
            "{prefix}: [{}] {}{kind_note}{sup_note}.",
            rev.uid, rev.title
        ));
    }
    if matched_axioms.is_empty() && active_hits.is_empty() && matched_revoked.is_none() {
        counter_parts.push(
            "No workspace axiom, active ADR, or revoked precedent matched directly; review reversibility, blast radius, and rollback criteria manually."
                .to_string(),
        );
    }
    counter_parts.join(" ")
}

/// Build the 3-slot monotonic Steelman blind-spot rubric with bi-directional active-ADR framing
/// and `revocation_kind`-aware Slot 3 wording.
#[allow(clippy::too_many_arguments)]
pub fn build_bidirectional_rubric(
    effective_reversibility: Reversibility,
    matched_axioms: &[(Vec<String>, ConstitutionAxiom)],
    matched_guardians: &[(usize, f32, GuardianWatchEntry)],
    active_hits: &[(&RecallNodeHit, HitEpistemicSignals)],
    matched_revoked: Option<&RevokedDecisionHit>,
    primary_lens_anchor: Option<(String, String, String)>,
    query_for_brief: &str,
) -> [BlindSpotDimension; 3] {
    let active_hits = &active_hits[..active_hits.len().min(2)];
    let mut next_hit_idx: usize = 0;

    // Slot 1: Matched constitutional axiom, matched active ADR, risk lens, or rollback checkpoint.
    let (slot1_cat, slot1_q, slot1_ev) = if let Some((overlap, ax)) = matched_axioms.first() {
        (
            format!("Axiom Tension ({})", ax.id),
            format!(
                "How does this proposal satisfy [{}] without regressing `{}`?",
                ax.id,
                overlap.join(", ")
            ),
            format!("[{}] {}", ax.id, ax.statement),
        )
    } else if let Some((hit, sigs)) = active_hits.get(next_hit_idx) {
        next_hit_idx += 1;
        let (cat, q) = active_adr_question(hit, sigs, "primary");
        (cat, q, format_hit_brief_with_signals(hit, query_for_brief, sigs))
    } else if let Some((lens_cat, lens_q, lens_ev)) = primary_lens_anchor {
        (lens_cat, lens_q, lens_ev)
    } else {
        (
            "Reversibility & Rollback".to_string(),
            format!(
                "What is the concrete rollback path and blast radius if this `{}` change regresses?",
                effective_reversibility.as_str()
            ),
            "Unanchored: no matching ADR or axiom.".to_string(),
        )
    };

    // Slot 2: Matched guardian domain, secondary axiom, next unconsumed active ADR, or input boundary.
    let (slot2_cat, slot2_q, slot2_ev) = if let Some((_, _, gw)) = matched_guardians.first() {
        let ev = match active_hits.get(next_hit_idx) {
            Some((hit, sigs)) => {
                next_hit_idx += 1;
                format!(
                    "{} ({}) | {}",
                    gw.domain,
                    gw.sensitivity,
                    format_hit_brief_with_signals(hit, query_for_brief, sigs)
                )
            }
            None => format!("{} ({})", gw.domain, gw.sensitivity),
        };
        (
            format!("Guardian Scope ({})", gw.sensitivity),
            format!(
                "Under watched domain `{}` ({}), what failure mode or trust-boundary violation could this proposal introduce?",
                gw.domain, gw.sensitivity
            ),
            ev,
        )
    } else if let Some((overlap, ax2)) = matched_axioms.get(1) {
        (
            format!("Secondary Axiom ({})", ax2.id),
            format!(
                "How does this proposal uphold [{}] around `{}`?",
                ax2.id,
                overlap.join(", ")
            ),
            format!("[{}] {}", ax2.id, ax2.statement),
        )
    } else if let Some((hit, sigs)) = active_hits.get(next_hit_idx) {
        next_hit_idx += 1;
        let (cat, q) = active_adr_question(hit, sigs, "boundary");
        (cat, q, format_hit_brief_with_signals(hit, query_for_brief, sigs))
    } else {
        (
            "Failure & Input Boundaries".to_string(),
            "Which malformed, concurrent, or degraded inputs could cause silent failure or resource exhaustion?".to_string(),
            "Unanchored: no matching guardian_watch domain.".to_string(),
        )
    };

    // Slot 3: `revocation_kind`-aware revoked precedent, secondary guardian, next active ADR, or proof.
    let (slot3_cat, slot3_q, slot3_ev) = if let Some(rev) = matched_revoked {
        let kind_note = rev
            .revocation_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|k| format!(" [{k}]"))
            .unwrap_or_default();
        let sup_note = rev
            .superseded_by
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!(" (superseded by {s})"))
            .unwrap_or_default();
        let (cat, q) = match classify_revocation_framing(rev) {
            RevocationFraming::FailurePrecedent => (
                format!("Revoked Failure Precedent ({})", rev.uid),
                format!(
                    "How does this proposal avoid repeating the failure mode behind revoked [{}] ({}){kind_note}{sup_note}?",
                    rev.uid, rev.title
                ),
            ),
            RevocationFraming::ArchitecturalEvolution => (
                format!("Superseded Architectural Context ({})", rev.uid),
                format!(
                    "How does this proposal align with the architectural evolution replacing [{}] ({}){kind_note}{sup_note} without regressing its trade-offs?",
                    rev.uid, rev.title
                ),
            ),
            RevocationFraming::HistoricalRevocation => (
                format!("Historical Revoked Precedent ({})", rev.uid),
                format!(
                    "What historical constraints or trade-offs from revoked [{}] ({}) remain relevant to this proposal?",
                    rev.uid, rev.title
                ),
            ),
        };
        let ev = format!(
            "[{}] [{}] {}: {}",
            rev.uid,
            revocation_kind_display_tag(rev),
            rev.title,
            truncate_utf8_word_boundary_ellipsis(&rev.body, 140)
        );
        (cat, q, ev)
    } else if let Some((_, _, gw2)) = matched_guardians.get(1) {
        let ev = match active_hits.get(next_hit_idx) {
            Some((hit, sigs)) => format!(
                "{} ({}) | {}",
                gw2.domain,
                gw2.sensitivity,
                format_hit_brief_with_signals(hit, query_for_brief, sigs)
            ),
            None => format!("{} ({})", gw2.domain, gw2.sensitivity),
        };
        (
            format!("Secondary Guardian ({})", gw2.sensitivity),
            format!(
                "What measurable ceiling or invariant protects `{}` ({}) under this design?",
                gw2.domain, gw2.sensitivity
            ),
            ev,
        )
    } else if let Some((hit, sigs)) = active_hits.get(next_hit_idx) {
        let (cat, q) = active_adr_question(hit, sigs, "secondary");
        (cat, q, format_hit_brief_with_signals(hit, query_for_brief, sigs))
    } else {
        (
            "Falsifiable Verification".to_string(),
            "What automated test or benchmark would falsify this proposal's core assumptions before merge?".to_string(),
            "Unanchored: no matching revoked precedent.".to_string(),
        )
    };

    [
        BlindSpotDimension {
            slot: 1,
            category: slot1_cat,
            challenge_question: slot1_q,
            anchored_evidence: slot1_ev,
        },
        BlindSpotDimension {
            slot: 2,
            category: slot2_cat,
            challenge_question: slot2_q,
            anchored_evidence: slot2_ev,
        },
        BlindSpotDimension {
            slot: 3,
            category: slot3_cat,
            challenge_question: slot3_q,
            anchored_evidence: slot3_ev,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EpistemicStatus, NodeType, Sensitivity};

    fn dummy_revoked(kind: Option<&str>, sup: Option<&str>) -> RevokedDecisionHit {
        RevokedDecisionHit {
            uid: "ADR-OLD".to_string(),
            title: "Legacy SQLite Queue".to_string(),
            body: "Replaced during storage redesign.".to_string(),
            sensitivity: Sensitivity::Shareable,
            valid_from: "2026-01-01".to_string(),
            superseded_by: sup.map(ToOwned::to_owned),
            revocation_kind: kind.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn revocation_framing_distinguishes_failures_from_architectural_evolution() {
        let failed = dummy_revoked(Some("failed_in_production"), None);
        assert_eq!(classify_revocation_framing(&failed), RevocationFraming::FailurePrecedent);
        assert!(format_prior_failure_entry(&failed).contains("[failed_in_production]"));

        let vetoed = dummy_revoked(Some("vetoed_security"), None);
        assert_eq!(classify_revocation_framing(&vetoed), RevocationFraming::FailurePrecedent);

        let evolved = dummy_revoked(Some("superseded_by_evolution"), Some("ADR-NEW"));
        assert_eq!(classify_revocation_framing(&evolved), RevocationFraming::ArchitecturalEvolution);
        let evo_entry = format_prior_failure_entry(&evolved);
        assert!(evo_entry.contains("[superseded_by_evolution]"));
        assert!(evo_entry.contains("(superseded by ADR-NEW)"));

        let none_sup = dummy_revoked(None, Some("ADR-NEW"));
        assert_eq!(classify_revocation_framing(&none_sup), RevocationFraming::ArchitecturalEvolution);

        let none_plain = dummy_revoked(None, None);
        assert_eq!(classify_revocation_framing(&none_plain), RevocationFraming::HistoricalRevocation);

        let rubric = build_bidirectional_rubric(
            Reversibility::OneWayDoor,
            &[],
            &[],
            &[],
            Some(&evolved),
            None,
            "storage redesign",
        );
        assert!(rubric[2].category.contains("Superseded Architectural Context"));
        assert!(!rubric[2].challenge_question.to_ascii_lowercase().contains("failure mode"));
    }

    #[test]
    fn bidirectional_rubric_questions_contested_or_drifted_active_adr() {
        let hit = RecallNodeHit {
            uid: "ADR-STALE".to_string(),
            namespace: "ws:test".to_string(),
            node_type: NodeType::Decision,
            title: "Use 5s polling loop".to_string(),
            body: "Poll backend every 5s.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            sensitivity: Sensitivity::Shareable,
            valid_from: "2025-01-01".to_string(),
            wal_seq: 1,
            review_horizon_days: 180,
            review_due: true,
            last_reviewed_at: None,
            contest_status: Some("contested".to_string()),
            omitted_clauses: 0,
            total_clauses: 1,
            matched_bullet_flags: Vec::new(),
            bullet_source_indices: Vec::new(),
            bullet_uncondensed_flags: Vec::new(),
            stage1_incomplete: false,
            amended_by: vec!["ADR-AMEND-1".to_string()],
            conflicts_with: Vec::new(),
            rrf_score: 0.9,
        };
        let sigs = HitEpistemicSignals {
            assumptions: vec!["Single-tenant host".to_string()],
            revisit_if: vec!["Multi-region rollout begins".to_string()],
            drift_tags: vec!["dead path_globs".to_string()],
        };
        let active = vec![(&hit, sigs)];
        let ct = build_bidirectional_counter_thesis(
            "Replace polling with push notifications",
            Reversibility::OneWayDoor,
            None,
            &[],
            &active,
            None,
            "push notifications",
        );
        assert!(ct.contains("Matched verified record:"), "{ct}");
        assert!(ct.contains("CONTESTED"), "{ct}");
        assert!(ct.contains("REVIEW_DUE"), "{ct}");
        assert!(ct.contains("amended_by=ADR-AMEND-1"), "{ct}");
        let rubric = build_bidirectional_rubric(
            Reversibility::OneWayDoor,
            &[],
            &[],
            &active,
            None,
            None,
            "push notifications",
        );
        assert!(
            rubric[0].category.contains("Bi-Directional Premise Check"),
            "{:?}",
            rubric[0]
        );
        assert!(
            rubric[0].challenge_question.contains("uphold")
                && rubric[0].challenge_question.contains("challenge its premises"),
            "{:?}",
            rubric[0]
        );
    }
}
