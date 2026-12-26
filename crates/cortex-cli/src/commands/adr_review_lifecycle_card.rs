//! Lossless `<U+XXXX>`-escaped `/dev/tty` review cards for `cortex adr review`
//! (`--reaffirm`, `--contest`, `--resolve-contest`, `--deprecate`, `--co-sign`, and
//! `--import-ledger`).

#![forbid(unsafe_code)]

use crate::tui::sanitize::escape_for_terminal_review;

const MAX_META_FIELD_CHARS: usize = 200;

fn escape_trunc(s: &str, max_chars: usize) -> (String, usize) {
    let (escaped, hidden) = escape_for_terminal_review(s);
    let mut chars = escaped.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        (format!("{truncated}..."), hidden)
    } else {
        (truncated, hidden)
    }
}

/// Parameters for rendering a lossless `<U+XXXX>`-escaped `/dev/tty` review card for `cortex adr review`.
pub(crate) struct AdrReviewCardInput<'a> {
    pub namespace: &'a str,
    pub mode_label: &'a str,
    pub uid: &'a str,
    pub title: Option<&'a str>,
    pub file_rel: Option<&'a str>,
    pub effective_sensitivity: &'a str,
    pub eligible_for_git_ledger: bool,
    pub revocation_kind: Option<&'a str>,
    pub superseded_by: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub signer: Option<&'a str>,
    pub is_team_mode: bool,
    pub will_sync_db: bool,
    pub projected_required_quorum: Option<usize>,
    pub projected_stage_pending_deprecate: bool,
}

/// Build lossless `<U+XXXX>`-escaped `/dev/tty` review card lines for `cortex adr review`.
/// Never writes to stdout/stderr or creates SQLite sidecars.
pub(crate) fn build_adr_review_card_lines(input: &AdrReviewCardInput<'_>) -> (String, Vec<String>) {
    let (uid_esc, c0) = escape_for_terminal_review(input.uid);
    let (ns_esc, c1) = escape_for_terminal_review(input.namespace);
    let (mode_esc, c2) = escape_for_terminal_review(input.mode_label);
    let (sens_esc, c3) = escape_for_terminal_review(input.effective_sensitivity);
    let mut hidden = c0 + c1 + c2 + c3;
    let signer_esc = input
        .signer
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (esc, c) = escape_trunc(s, 64);
            hidden += c;
            esc
        })
        .unwrap_or_else(|| "local_human_tty".to_string());

    let mut lines = vec![
        "---- ADR Lifecycle Review Card (cortex adr review) ----".to_string(),
        format!("  action: {mode_esc} | UID: {uid_esc} | namespace: {ns_esc}"),
        format!(
            "  signer: {signer_esc} | governance: {} | sync_sqlite: {}",
            if input.is_team_mode {
                "team (SSHSIG)"
            } else {
                "solo (host pin)"
            },
            input.will_sync_db,
        ),
        format!(
            "  sensitivity: {sens_esc} | git_ledger: {}",
            if input.eligible_for_git_ledger {
                "_cortex/adr_lifecycle.json (Git-tracked)"
            } else {
                "SQLite-only (H12 local_only / non-Markdown guard)"
            }
        ),
    ];
    if let Some(req_q) = input.projected_required_quorum {
        if input.projected_stage_pending_deprecate {
            lines.push(format!(
                "  quorum: staging PENDING HITL deprecation in SQLite (requires {req_q}; complete via `cortex approve <MUT_ID> --sign-key <KEY>`)"
            ));
        } else {
            lines.push(format!(
                "  quorum: awaiting co-signers (requires {req_q}; SQLite sync deferred until quorum)"
            ));
        }
    }
    if let Some(title) = input.title.map(str::trim).filter(|s| !s.is_empty()) {
        let (t_esc, c) = escape_trunc(title, MAX_META_FIELD_CHARS);
        hidden += c;
        lines.push(format!("  title: {t_esc}"));
    }
    if let Some(rel) = input.file_rel.map(str::trim).filter(|s| !s.is_empty()) {
        let (rel_esc, c) = escape_for_terminal_review(rel);
        hidden += c;
        lines.push(format!("  backing_file: {rel_esc}"));
    }
    if let Some(kind) = input.revocation_kind.map(str::trim).filter(|s| !s.is_empty()) {
        let (k_esc, c) = escape_for_terminal_review(kind);
        hidden += c;
        lines.push(format!("  revocation_kind: {k_esc}"));
    }
    if let Some(sup) = input.superseded_by.map(str::trim).filter(|s| !s.is_empty()) {
        let (s_esc, c) = escape_for_terminal_review(sup);
        hidden += c;
        lines.push(format!("  superseded_by: {s_esc}"));
    }
    if let Some(r) = input.reason.map(str::trim).filter(|s| !s.is_empty()) {
        let (r_esc, c) = escape_trunc(r, MAX_META_FIELD_CHARS);
        hidden += c;
        lines.push(format!("  reason: {r_esc}"));
    }
    if hidden > 0 {
        lines.push(format!(
            "  WARNING: {hidden} control/invisible character(s) found (shown as <U+XXXX>); verify no hidden instructions are present"
        ));
    }
    lines.push(crate::fmt::REVIEW_CLOSING_FENCE.to_string());
    lines.push("-------------------------------------------------------".to_string());
    (format!("{mode_esc} {uid_esc}"), lines)
}

/// Build lossless `<U+XXXX>`-escaped `/dev/tty` review card lines for `cortex adr review --import-ledger`.
pub(crate) fn build_import_ledger_review_card_lines(
    namespace: &str,
    ledger_id: &str,
    ledger_revision: u64,
    ledger_blake3: &str,
    active_uids: &[String],
    deprecated_uids: &[String],
    is_team_mode: bool,
) -> (String, Vec<String>) {
    let (ns_esc, c0) = escape_for_terminal_review(namespace);
    let (lid_esc, c1) = escape_for_terminal_review(ledger_id);
    let (b3_esc, c2) = escape_for_terminal_review(ledger_blake3);
    let mut hidden = c0 + c1 + c2;
    let mut lines = vec![
        "---- ADR Lifecycle Import Review Card (cortex adr review --import-ledger) ----".to_string(),
        format!(
            "  namespace: {ns_esc} | governance: {}",
            if is_team_mode {
                "team (M-of-N SSHSIG verified)"
            } else {
                "solo (writes host-local 0600 keyed-MAC pin)"
            }
        ),
        format!("  ledger_id: {lid_esc} | revision: {ledger_revision}"),
        format!("  ledger_blake3: {b3_esc}"),
        format!(
            "  entries: {} total ({} active, {} deprecated)",
            active_uids.len() + deprecated_uids.len(),
            active_uids.len(),
            deprecated_uids.len()
        ),
    ];
    if !deprecated_uids.is_empty() {
        let sample: Vec<String> = deprecated_uids
            .iter()
            .take(12)
            .map(|u| {
                let (e, c) = escape_for_terminal_review(u);
                hidden += c;
                e
            })
            .collect();
        let more = if deprecated_uids.len() > 12 {
            format!(" (+{} more)", deprecated_uids.len() - 12)
        } else {
            String::new()
        };
        lines.push(format!("  deprecated_uids: {}{more}", sample.join(", ")));
    }
    if !active_uids.is_empty() {
        let sample: Vec<String> = active_uids
            .iter()
            .take(12)
            .map(|u| {
                let (e, c) = escape_for_terminal_review(u);
                hidden += c;
                e
            })
            .collect();
        let more = if active_uids.len() > 12 {
            format!(" (+{} more)", active_uids.len() - 12)
        } else {
            String::new()
        };
        lines.push(format!("  active_uids: {}{more}", sample.join(", ")));
    }
    if hidden > 0 {
        lines.push(format!(
            "  WARNING: {hidden} control/invisible character(s) found (shown as <U+XXXX>); verify no hidden instructions are present"
        ));
    }
    lines.push(crate::fmt::REVIEW_CLOSING_FENCE.to_string());
    lines.push(
        "------------------------------------------------------------------------------".to_string(),
    );
    (
        format!(
            "import-ledger rev={} ({} entries)",
            ledger_revision,
            active_uids.len() + deprecated_uids.len()
        ),
        lines,
    )
}
