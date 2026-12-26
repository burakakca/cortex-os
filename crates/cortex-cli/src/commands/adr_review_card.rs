//! Pre-Seal Adversarial Review Cards, TOCTOU governance/blob binding verification, and strictly
//! read-only Steelman provenance inspection for `cortex adr stamp --staged` and `cortex decide`.
//!
//! Every untrusted string passes through lossless [`crate::tui::escape_for_terminal_review`] so
//! ANSI/OSC/APC/C1/bidi/invisible characters are displayed visibly as `<U+XXXX>` exclusively on
//! `/dev/tty` (never leaked to stdout or stderr).

#![forbid(unsafe_code)]

use super::adr_sync_guard::IncomingAdrSnapshot;
use super::common::{resolve_cortex_db_path_no_create, try_resolve_cortex_home_dir};
use crate::adr::{StagedAdrRawItem, collect_staged_adrs_raw_verified};
use crate::fmt::{REVIEW_CLOSING_FENCE, ReviewCard};
#[cfg(test)]
use crate::fmt::{REVIEW_DEFAULT_TERMINAL_COLS, review_content_width};
use crate::ipc::current_euid;
use crate::tui::escape_for_terminal_review;
use cortex_core::adr_health::review_support::{
    ReviewConflictPreview, evaluate_candidate_review_preview,
    evaluate_candidate_review_preview_with_excludes,
};
use cortex_core::adr_health::{OpenRoOutcome, ScipHealthStatus, open_sqlite_readonly_wal_safe};
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::util::{
    format_utc_iso8601_from_unix_secs, parse_iso_epoch_days, truncate_utf8_word_boundary,
};
use cortex_core::{
    MaintainersRegistry, PolicyLockfile, Reversibility, Sensitivity, extract_path_globs_from_text,
    verify_policy_lock_nofollow,
};
use rusqlite::params;
use std::path::{Path, PathBuf};

pub(crate) const ADR_WARN_OMITTED_SENSITIVITY: &str = "ADR_OMITTED_SENSITIVITY";
const STEELMAN_PROVENANCE_LOOKBACK_DAYS: i64 = 14;
const MAX_SINGLE_ADR_BODY_REVIEW_LINES: usize = 32;
const MAX_MULTI_ADR_BODY_REVIEW_LINES: usize = 16;
const MAX_DECIDE_BODY_REVIEW_LINES: usize = 24;
const MAX_META_FIELD_CHARS: usize = 160;

const SQL_EVENTS_GOV_STEELMAN: &str = "SELECT created_at, rule_or_uid
     FROM governance_events
     WHERE namespace = ?1
       AND event_kind = 'steelman_challenge'
       AND created_at >= ?2
     ORDER BY created_at DESC
     LIMIT 64";

const SQL_EVENTS_AUDIT_STEELMAN: &str = "SELECT created_at, target_uid
     FROM audit_ledger
     WHERE namespace = ?1
       AND action = 'STEELMAN_CHALLENGE'
       AND created_at >= ?2
     ORDER BY seq DESC
     LIMIT 64";

/// Snapshot of governance lockfile + maintainers registry digests captured before `/dev/tty`
/// PIN confirmation so post-PIN TOCTOU verification detects creation, deletion, or mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GovernanceDigestBinding {
    pub policy_lock_blake3: Option<String>,
    pub maintainers_raw_blake3: Option<[u8; 32]>,
}

impl GovernanceDigestBinding {
    pub(crate) fn from_loaded(
        policy_lock: Option<&PolicyLockfile>,
        maintainers_blake3: Option<[u8; 32]>,
    ) -> Self {
        Self {
            policy_lock_blake3: policy_lock.map(|l| l.lock_blake3.clone()),
            maintainers_raw_blake3: maintainers_blake3,
        }
    }
}

/// Complete pre-stamp metadata for a staged ADR file inspected before PIN confirmation or disk mutation.
#[derive(Debug, Clone)]
pub(crate) struct PreStampStagedEntry {
    pub raw_item: StagedAdrRawItem,
    pub snapshot: IncomingAdrSnapshot,
    pub is_high_risk_frontmatter: bool,
    pub sensitivity_was_omitted: bool,
    pub has_steelman_section: bool,
    pub missing_one_way_sections: Vec<&'static str>,
    pub hygiene_warnings: Vec<(String, String)>,
    pub is_unchanged_team_denied: bool,
    pub has_modified_sealed_error: bool,
    pub has_verified_team_approver: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SteelmanProvenanceStatus {
    VerifiedUid { timestamp: String },
    VerifiedWorkspace { timestamp: String },
    NotRecorded,
    EventsUnavailable(String),
}

fn append_hygiene_warning_lines(
    warnings: &[(String, String)],
    lines: &mut Vec<String>,
    meta_hidden: &mut usize,
) {
    for (code, msg) in warnings {
        let (c_esc, c_h) = escape_trunc(code, 48);
        let (m_esc, m_h) = escape_trunc(msg, MAX_META_FIELD_CHARS);
        *meta_hidden += c_h + m_h;
        lines.push(format!("  WARN [{c_esc}]: {m_esc}"));
    }
}

fn escape_trunc(raw: &str, max_chars: usize) -> (String, usize) {
    let (esc, cnt) = escape_for_terminal_review(raw);
    (truncate_utf8_word_boundary(&esc, max_chars), cnt)
}

fn resolve_sibling_db_paths(
    explicit_db: Option<&Path>,
) -> (Option<PathBuf>, Option<PathBuf>, Option<PathBuf>) {
    if let Some(db) = explicit_db {
        let parent = match db.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        return (
            Some(db.to_path_buf()),
            Some(parent.join("cortex_code.sqlite")),
            Some(parent.join("events.sqlite")),
        );
    }
    match try_resolve_cortex_home_dir() {
        Ok(ch) => (
            Some(ch.join("cortex.sqlite")),
            Some(ch.join("cortex_code.sqlite")),
            Some(ch.join("events.sqlite")),
        ),
        Err(_) => (None, None, None),
    }
}

/// Strictly read-only Steelman provenance check against `events.sqlite` (`allow_shm_create = false`,
/// zero disk writes or sidecars created). Handles `governance_events` and `audit_ledger` tables
/// independently so `AuditLedgerStore`-only databases degrade cleanly without errors.
pub(crate) fn lookup_steelman_provenance_readonly(
    events_db_opt: Option<&Path>,
    namespace: &str,
    target_uid_opt: Option<&str>,
    now_iso: &str,
    expected_euid: u32,
) -> SteelmanProvenanceStatus {
    let Some(events_db) = events_db_opt else {
        return SteelmanProvenanceStatus::NotRecorded;
    };
    let conn = match open_sqlite_readonly_wal_safe(events_db, expected_euid, false) {
        OpenRoOutcome::Opened(c) => c,
        OpenRoOutcome::Absent => return SteelmanProvenanceStatus::NotRecorded,
        OpenRoOutcome::SandboxRestricted(msg)
        | OpenRoOutcome::Unreadable(msg)
        | OpenRoOutcome::Tamper(msg) => return SteelmanProvenanceStatus::EventsUnavailable(msg),
    };

    let cutoff_iso = parse_iso_epoch_days(now_iso)
        .map(|d| (d - STEELMAN_PROVENANCE_LOOKBACK_DAYS).max(0) * 86_400)
        .map(format_utc_iso8601_from_unix_secs)
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());

    let mut fallback_ws_ts: Option<String> = None;

    for sql in [SQL_EVENTS_GOV_STEELMAN, SQL_EVENTS_AUDIT_STEELMAN] {
        let Ok(mut stmt) = conn.prepare(sql) else {
            continue;
        };
        let Ok(rows) = stmt.query_map(params![namespace, cutoff_iso], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        }) else {
            continue;
        };
        for (ts, uid_opt) in rows.flatten() {
            if let (Some(expected), Some(recorded)) = (target_uid_opt, uid_opt.as_deref())
                && recorded.trim().eq_ignore_ascii_case(expected.trim())
            {
                return SteelmanProvenanceStatus::VerifiedUid { timestamp: ts };
            }
            if fallback_ws_ts.is_none() {
                fallback_ws_ts = Some(ts);
            }
        }
    }

    match fallback_ws_ts {
        Some(ts) => SteelmanProvenanceStatus::VerifiedWorkspace { timestamp: ts },
        None => SteelmanProvenanceStatus::NotRecorded,
    }
}

fn append_conflict_and_blast_lines(
    preview: &ReviewConflictPreview,
    lines: &mut Vec<String>,
    meta_hidden: &mut usize,
) {
    if preview.glob_matches.is_empty() {
        lines.push("  path_globs: (none — unscoped workspace-wide decision)".to_string());
    } else {
        let mut parts = Vec::with_capacity(preview.glob_matches.len());
        let mut dead_count = 0usize;
        for gm in &preview.glob_matches {
            let (g_esc, cnt) = escape_trunc(&gm.glob, MAX_META_FIELD_CHARS);
            *meta_hidden += cnt;
            if gm.unverifiable {
                parts.push(format!("{g_esc} (unverifiable)"));
            } else if gm.matched_files == 0 {
                dead_count += 1;
                parts.push(format!("{g_esc} (0 files — DEAD GLOB!)"));
            } else {
                parts.push(format!("{g_esc} ({} file(s))", gm.matched_files));
            }
        }
        lines.push(format!("  path_globs: {}", parts.join(", ")));
        if dead_count > 0 {
            lines.push(format!(
                "  WARNING: {dead_count} path_glob(s) match 0 workspace files."
            ));
        }
    }

    if !preview.overlapping_adrs.is_empty() {
        lines.push("  overlapping active ADRs:".to_string());
        for peer in &preview.overlapping_adrs {
            let (u_esc, c1) = escape_trunc(&peer.uid, 80);
            let (t_esc, c2) = escape_trunc(&peer.title, MAX_META_FIELD_CHARS);
            *meta_hidden += c1 + c2;
            lines.push(format!("    - [{u_esc}] ({}) {t_esc}", peer.source));
        }
    }

    if !preview.unit_conflicts.is_empty() {
        lines.push("  WARNING [UNIT PARAMETER CONFLICTS]:".to_string());
        for uc in &preview.unit_conflicts {
            let (u_esc, c1) = escape_trunc(&uc.related_uid, 80);
            let (d_esc, c2) = escape_trunc(&uc.detail, MAX_META_FIELD_CHARS);
            *meta_hidden += c1 + c2;
            lines.push(format!(
                "    - conflicts with [{u_esc}] on dimension `{}` ({d_esc})",
                uc.dimension
            ));
        }
    }

    if !preview.active_conflicts.is_empty() {
        lines.push("  WARNING [ACTIVE CONFLICTS_WITH EDGES]:".to_string());
        for cf in &preview.active_conflicts {
            let (s_esc, c1) = escape_trunc(&cf.src_uid, 80);
            let (d_esc, c2) = escape_trunc(&cf.dst_uid, 80);
            *meta_hidden += c1 + c2;
            lines.push(format!("    - active conflict: [{s_esc}] <-> [{d_esc}]"));
        }
    }

    if !preview.overlapping_axioms.is_empty() {
        lines.push("  overlapping CONSTITUTIONAL axioms:".to_string());
        for ax in &preview.overlapping_axioms {
            let (id_esc, c1) = escape_trunc(&ax.id, 64);
            let (stmt_esc, c2) = escape_trunc(&ax.statement, MAX_META_FIELD_CHARS);
            *meta_hidden += c1 + c2;
            lines.push(format!("    - [{id_esc}]: {stmt_esc}"));
        }
    }

    let br = &preview.scip_blast_radius;
    if br.status == ScipHealthStatus::Fresh {
        lines.push(format!(
            "  SCIP 1-hop blast radius (HEAD-fresh, {} scoped file(s)): {} incoming caller(s) across {} file(s), {} outgoing dependency(ies) across {} file(s)",
            br.scoped_files_checked,
            br.incoming_caller_symbols,
            br.incoming_caller_files,
            br.outgoing_dep_symbols,
            br.outgoing_dep_files,
        ));
        if !br.top_incoming_samples.is_empty() {
            let mut samp = Vec::with_capacity(br.top_incoming_samples.len());
            for s in &br.top_incoming_samples {
                let (dn, c1) = escape_trunc(&s.display_name, 64);
                let (fp, c2) = escape_trunc(&s.file_path, 96);
                *meta_hidden += c1 + c2;
                samp.push(format!("{dn} ({fp}, {})", s.rel_kind));
            }
            lines.push(format!("    top incoming callers: {}", samp.join("; ")));
        }
    } else if let Some(ref detail) = br.detail {
        let (d_esc, cnt) = escape_trunc(detail, MAX_META_FIELD_CHARS);
        *meta_hidden += cnt;
        lines.push(format!(
            "  SCIP 1-hop blast radius: skipped ({}: {d_esc})",
            br.status.as_str()
        ));
    }
}

fn append_steelman_provenance_line(
    reversibility: Reversibility,
    provenance: &SteelmanProvenanceStatus,
    has_steelman_section_opt: Option<bool>,
    lines: &mut Vec<String>,
    meta_hidden: &mut usize,
) {
    if reversibility != Reversibility::OneWayDoor {
        return;
    }
    match provenance {
        SteelmanProvenanceStatus::VerifiedUid { timestamp } => {
            let (ts, cnt) = escape_trunc(timestamp, 64);
            *meta_hidden += cnt;
            lines.push(format!(
                "  Steelman provenance: VERIFIED (recorded in events.sqlite at {ts}, exact UID match)"
            ));
        }
        SteelmanProvenanceStatus::VerifiedWorkspace { timestamp } => {
            let (ts, cnt) = escape_trunc(timestamp, 64);
            *meta_hidden += cnt;
            lines.push(format!(
                "  Steelman provenance: FOUND recent workspace challenge in events.sqlite at {ts} (unmatched UID)"
            ));
        }
        SteelmanProvenanceStatus::NotRecorded => match has_steelman_section_opt {
            Some(true) => lines.push(
                "  Steelman provenance: ADVISORY — no events.sqlite Steelman record found (## Steelman section present; confirm live cortex_steelman_challenge blind spots were reviewed)"
                    .to_string(),
            ),
            Some(false) => lines.push(
                "  Steelman provenance: WARNING — no events.sqlite record AND no ## Steelman section found for this one_way_door ADR; run cortex_steelman_challenge before sealing!"
                    .to_string(),
            ),
            None => lines.push(
                "  Steelman provenance: ADVISORY — no cortex_steelman_challenge record found in events.sqlite for this one_way_door decision; confirm blind spots were reviewed"
                    .to_string(),
            ),
        },
        SteelmanProvenanceStatus::EventsUnavailable(detail) => {
            let (d, cnt) = escape_trunc(detail, MAX_META_FIELD_CHARS);
            *meta_hidden += cnt;
            lines.push(format!(
                "  Steelman provenance: ADVISORY — events.sqlite unavailable ({d}); verify cortex_steelman_challenge was reviewed manually"
            ));
        }
    }
}

/// Build lossless `<U+XXXX>`-escaped, gutter-quoted `/dev/tty` Pre-Seal Adversarial Review Card
/// for `cortex adr stamp --staged` wrapped to `content_width`, supporting in-process `[f]`
/// full-body expansion. Never writes to stdout/stderr or creates SQLite sidecars.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_stamp_review_card_with_width(
    workspace: &Path,
    db_path: &Path,
    namespace: &str,
    entries: &[PreStampStagedEntry],
    signer: Option<&str>,
    allow_restamp: bool,
    now_iso: &str,
    content_width: usize,
) -> (String, ReviewCard) {
    let euid = current_euid();
    let (db_opt, code_db_opt, events_db_opt) = resolve_sibling_db_paths(Some(db_path));
    let mut card = ReviewCard::new(
        "---- Pre-Seal Adversarial Review Card (cortex adr stamp --staged) ----",
    );
    let mut uid_summary = Vec::with_capacity(entries.len());
    let body_line_cap = if entries.len() <= 1 {
        MAX_SINGLE_ADR_BODY_REVIEW_LINES
    } else {
        MAX_MULTI_ADR_BODY_REVIEW_LINES
    };

    for (idx, entry) in entries.iter().enumerate() {
        let snap = &entry.snapshot;
        let (uid_esc, c0) = escape_for_terminal_review(&snap.uid);
        let (path_esc, c1) = escape_for_terminal_review(&entry.raw_item.relative_path);
        let (title_esc, c2) = escape_for_terminal_review(&snap.title);
        let mut meta_hidden = c0 + c1 + c2;
        uid_summary.push(uid_esc.clone());

        let eff_rev = snap.reversibility.unwrap_or(Reversibility::OneWayDoor);
        let eff_sens = snap.sensitivity.unwrap_or(Sensitivity::Shareable);
        let sens_display = if entry.sensitivity_was_omitted {
            "shareable (default — visible to cloud_llm; set sensitivity: local_only explicitly for confidential ADRs)"
                .to_string()
        } else if eff_sens == Sensitivity::LocalOnly {
            "local_only (hidden from cloud_llm harnesses)".to_string()
        } else {
            format!("{} (visible to cloud_llm harnesses)", eff_sens.as_str())
        };
        let signer_note = signer
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                let (esc, c) = escape_trunc(s, 64);
                meta_hidden += c;
                esc
            })
            .unwrap_or_else(|| "local_human_tty".to_string());

        let mut lines = Vec::new();
        if entries.len() > 1 {
            lines.push(format!("  === Staged ADR {}/{} ===", idx + 1, entries.len()));
        }
        lines.push(format!(
            "  UID: {uid_esc} | file: {path_esc} | reversibility: {} | signer: {signer_note}{}",
            eff_rev.as_str(),
            if allow_restamp { " | --allow-restamp" } else { "" }
        ));
        lines.push(format!("  title: {title_esc}"));
        lines.push(format!("  sensitivity: {sens_display}"));
        if entry.sensitivity_was_omitted {
            lines.push(format!(
                "  WARN [{ADR_WARN_OMITTED_SENSITIVITY}]: frontmatter omitted `sensitivity:`; stamping defaults to `shareable`."
            ));
        }

        if !entry.missing_one_way_sections.is_empty() {
            lines.push(format!(
                "  WARNING [MISSING ONE-WAY-DOOR SECTIONS]: missing {} — entering the 4-digit PIN below explicitly confirms sealing without these sections.",
                entry.missing_one_way_sections.join(", ")
            ));
        }
        append_hygiene_warning_lines(&entry.hygiene_warnings, &mut lines, &mut meta_hidden);

        for (label, vals) in [
            ("amends", &snap.amends),
            ("depends_on", &snap.depends_on),
            ("exclude_path_globs", &snap.exclude_path_globs),
            ("assumptions", &snap.assumptions),
            ("revisit_if", &snap.revisit_if),
            ("verified_by", &snap.verified_by),
        ] {
            if !vals.is_empty() {
                let mut rendered_vals = Vec::with_capacity(vals.len());
                for v in vals {
                    let (v_esc, c) = escape_trunc(v, MAX_META_FIELD_CHARS);
                    meta_hidden += c;
                    rendered_vals.push(v_esc);
                }
                lines.push(format!("  {label}: {}", rendered_vals.join("; ")));
            }
        }

        let preview = evaluate_candidate_review_preview_with_excludes(
            workspace,
            db_opt.as_deref(),
            code_db_opt.as_deref(),
            namespace,
            "strictly_local",
            &snap.uid,
            &snap.title,
            &snap.parsed_body,
            &snap.path_globs,
            &snap.exclude_path_globs,
            &snap.amends,
            euid,
        );
        append_conflict_and_blast_lines(&preview, &mut lines, &mut meta_hidden);

        let prov = lookup_steelman_provenance_readonly(
            events_db_opt.as_deref(),
            namespace,
            Some(&snap.uid),
            now_iso,
            euid,
        );
        append_steelman_provenance_line(
            eff_rev,
            &prov,
            Some(entry.has_steelman_section),
            &mut lines,
            &mut meta_hidden,
        );

        let block_label = if entries.len() > 1 {
            format!("body [{uid_esc}] (quoted untrusted content)")
        } else {
            "body (quoted untrusted content)".to_string()
        };
        let body_hidden = card.push_quoted_multiline(
            block_label,
            &snap.parsed_body,
            body_line_cap,
            content_width,
        );
        let (_, raw_hidden) = escape_for_terminal_review(&entry.raw_item.raw_md);
        let total_hidden = raw_hidden.max(body_hidden + meta_hidden);
        if total_hidden > 0 {
            lines.push(format!(
                "  WARNING: {total_hidden} control/invisible character(s) found (shown as <U+XXXX>); verify no hidden instructions are present"
            ));
        }
        card.extend_meta(lines);
    }

    let summary = format!("{} ADR(s): {}", uid_summary.len(), uid_summary.join(", "));
    (summary, card)
}

/// Convenience wrapper returning pre-rendered review card lines at default 80-column width.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_stamp_review_card_lines(
    workspace: &Path,
    db_path: &Path,
    namespace: &str,
    entries: &[PreStampStagedEntry],
    signer: Option<&str>,
    allow_restamp: bool,
    now_iso: &str,
) -> (String, Vec<String>) {
    let (summary, card) = build_stamp_review_card_with_width(
        workspace,
        db_path,
        namespace,
        entries,
        signer,
        allow_restamp,
        now_iso,
        review_content_width(REVIEW_DEFAULT_TERMINAL_COLS),
    );
    (summary, card.render_lines())
}

/// Build lossless `<U+XXXX>`-escaped, gutter-quoted `/dev/tty` Pre-Seal Adversarial Review Card
/// for `cortex decide`. Never writes to stdout/stderr or creates SQLite sidecars.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_decide_review_card_with_width(
    workspace: &Path,
    explicit_db: Option<&Path>,
    namespace: &str,
    explicit_uid: Option<&str>,
    title: &str,
    body: &str,
    reversibility: Reversibility,
    sensitivity: Sensitivity,
    reviewer_label: &str,
    now_iso: &str,
    content_width: usize,
) -> (String, ReviewCard) {
    let euid = current_euid();
    let (db_opt, code_db_opt, events_db_opt) = resolve_sibling_db_paths(explicit_db);
    let uid_raw = explicit_uid.unwrap_or("(auto-generated DEC-<12HEX>)");
    let (uid_esc, c0) = escape_for_terminal_review(uid_raw);
    let (ns_esc, c1) = escape_for_terminal_review(namespace);
    let (rev_esc, c2) = escape_trunc(reviewer_label, 64);
    let mut meta_hidden = c0 + c1 + c2;

    let sens_display = if sensitivity == Sensitivity::LocalOnly {
        "local_only (default — hidden from cloud_llm harnesses)".to_string()
    } else {
        format!("{} (visible to cloud_llm harnesses)", sensitivity.as_str())
    };

    let mut card = ReviewCard::new("---- Pre-Seal Adversarial Review Card (cortex decide) ----");
    let mut lines = vec![
        format!(
            "  UID: {uid_esc} | namespace: {ns_esc} | reversibility: {} | reviewer: {rev_esc}",
            reversibility.as_str()
        ),
        format!("  sensitivity: {sens_display}"),
    ];

    let globs = extract_path_globs_from_text(body);
    let preview = evaluate_candidate_review_preview(
        workspace,
        db_opt.as_deref(),
        code_db_opt.as_deref(),
        namespace,
        "strictly_local",
        explicit_uid.unwrap_or(""),
        title,
        body,
        &globs,
        euid,
    );
    append_conflict_and_blast_lines(&preview, &mut lines, &mut meta_hidden);

    let prov = lookup_steelman_provenance_readonly(
        events_db_opt.as_deref(),
        namespace,
        explicit_uid,
        now_iso,
        euid,
    );
    append_steelman_provenance_line(reversibility, &prov, None, &mut lines, &mut meta_hidden);

    let (title_esc, title_hidden) = escape_for_terminal_review(title);
    let body_hidden = card.push_quoted_multiline(
        "body (quoted untrusted content)",
        body,
        MAX_DECIDE_BODY_REVIEW_LINES,
        content_width,
    );
    let total_hidden = meta_hidden + title_hidden + body_hidden;
    if total_hidden > 0 {
        lines.push(format!(
            "  WARNING: {total_hidden} control/invisible character(s) found (shown as <U+XXXX>); verify no hidden instructions are present"
        ));
    }
    lines.push(format!("  title: {title_esc}"));
    card.extend_meta(lines);

    let target_summary = format!("{uid_esc} — {}", truncate_utf8_word_boundary(&title_esc, 96));
    (target_summary, card)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_decide_review_card_lines(
    workspace: &Path,
    explicit_db: Option<&Path>,
    namespace: &str,
    explicit_uid: Option<&str>,
    title: &str,
    body: &str,
    reversibility: Reversibility,
    sensitivity: Sensitivity,
    reviewer_label: &str,
    now_iso: &str,
) -> (String, Vec<String>) {
    let (summary, card) = build_decide_review_card_with_width(
        workspace,
        explicit_db,
        namespace,
        explicit_uid,
        title,
        body,
        reversibility,
        sensitivity,
        reviewer_label,
        now_iso,
        review_content_width(REVIEW_DEFAULT_TERMINAL_COLS),
    );
    (summary, card.render_lines())
}

/// Build lossless `<U+XXXX>`-escaped `/dev/tty` review card lines for `cortex adr amend`.
/// Never writes to stdout/stderr or creates SQLite sidecars.
pub(crate) fn build_amend_review_card_lines(
    namespace: &str,
    old_uid: &str,
    by_uid: &str,
    file_rel: Option<&str>,
    reason: Option<&str>,
    signer: Option<&str>,
    will_sync_db: bool,
) -> (String, Vec<String>) {
    let (old_esc, c0) = escape_for_terminal_review(old_uid);
    let (by_esc, c1) = escape_for_terminal_review(by_uid);
    let (ns_esc, c2) = escape_for_terminal_review(namespace);
    let mut hidden = c0 + c1 + c2;
    let signer_esc = signer
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (esc, c) = escape_trunc(s, 64);
            hidden += c;
            esc
        })
        .unwrap_or_else(|| "local_human_tty".to_string());

    let mut lines = vec![
        "---- ADR Amendment Review Card (cortex adr amend) ----".to_string(),
        format!("  amending ADR (--by): {by_esc} -> amended ADR: {old_esc}"),
        format!("  namespace: {ns_esc} | signer: {signer_esc} | sync_sqlite: {will_sync_db}"),
        "  effect: records non-deprecating AMENDS provenance (amended ADR remains ACTIVE)".to_string(),
    ];
    if let Some(rel) = file_rel {
        let (rel_esc, c) = escape_for_terminal_review(rel);
        hidden += c;
        lines.push(format!("  file: {rel_esc} (updates `amends:` list in place)"));
    } else {
        lines.push("  file: (none — DB-only amendment with origin=cli_db)".to_string());
    }
    if let Some(r) = reason.map(str::trim).filter(|s| !s.is_empty()) {
        let (r_esc, c) = escape_trunc(r, MAX_META_FIELD_CHARS);
        hidden += c;
        lines.push(format!("  reason: {r_esc}"));
    }
    if hidden > 0 {
        lines.push(format!(
            "  WARNING: {hidden} control/invisible character(s) found (shown as <U+XXXX>); verify no hidden instructions are present"
        ));
    }
    lines.push(REVIEW_CLOSING_FENCE.to_string());
    lines.push("------------------------------------------------------".to_string());
    (format!("{by_esc} amends {old_esc}"), lines)
}

/// Build lossless `<U+XXXX>`-escaped `/dev/tty` review card lines for `cortex adr conflict`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_conflict_review_card_lines(
    namespace: &str,
    mode: &str,
    canon_src: &str,
    canon_dst: &str,
    src_title: Option<&str>,
    dst_title: Option<&str>,
    reason: &str,
    signer: Option<&str>,
) -> (String, Vec<String>) {
    let (src_esc, c0) = escape_for_terminal_review(canon_src);
    let (dst_esc, c1) = escape_for_terminal_review(canon_dst);
    let (ns_esc, c2) = escape_for_terminal_review(namespace);
    let (reason_esc, c3) = escape_trunc(reason.trim(), MAX_META_FIELD_CHARS);
    let mut hidden = c0 + c1 + c2 + c3;
    let signer_esc = signer
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (esc, c) = escape_trunc(s, 64);
            hidden += c;
            esc
        })
        .unwrap_or_else(|| "local_human_tty".to_string());
    let effect = if mode == "declare" {
        "records active symmetric SQLite-local CONFLICTS_WITH edge (1-hop recall + warnings)"
    } else {
        "soft-deprecates active CONFLICTS_WITH edge and archives prior state in edge_revisions"
    };
    let mut lines = vec![
        "---- ADR Conflict Review Card (cortex adr conflict) ----".to_string(),
        format!("  mode: --{mode} | pair: {src_esc} <-> {dst_esc}"),
        format!("  namespace: {ns_esc} | signer: {signer_esc}"),
        format!("  effect: {effect}"),
    ];
    if let Some(t) = src_title.map(str::trim).filter(|s| !s.is_empty()) {
        let (t_esc, c) = escape_trunc(t, 120);
        hidden += c;
        lines.push(format!("  endpoint A ({src_esc}): {t_esc}"));
    }
    if let Some(t) = dst_title.map(str::trim).filter(|s| !s.is_empty()) {
        let (t_esc, c) = escape_trunc(t, 120);
        hidden += c;
        lines.push(format!("  endpoint B ({dst_esc}): {t_esc}"));
    }
    lines.push(format!("  reason: {reason_esc}"));
    if hidden > 0 {
        lines.push(format!(
            "  WARNING: {hidden} control/invisible character(s) found (shown as <U+XXXX>); verify no hidden instructions are present"
        ));
    }
    lines.push(REVIEW_CLOSING_FENCE.to_string());
    lines.push("--------------------------------------------------------".to_string());
    (format!("{mode} conflict {src_esc} <-> {dst_esc}"), lines)
}

/// Re-verify database symlink status and full `(Option<lock_blake3>, Option<maintainers_blake3>)`
/// governance binding after `/dev/tty` PIN confirmation (catching absent->present, present->absent,
/// or digest changes during the review window).
pub(crate) fn verify_governance_and_db_unchanged_post_pin(
    workspace: &Path,
    explicit_db: Option<&Path>,
    expected: &GovernanceDigestBinding,
) -> Result<(), String> {
    let resolved_db = resolve_cortex_db_path_no_create(explicit_db);
    if let Err(msg) = cortex_core::verify_no_symlink_chain_full(&resolved_db) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: database target `{}` failed symlink-chain check during review: {msg}",
            resolved_db.display()
        ));
    }
    let current_lock = verify_policy_lock_nofollow(workspace)?;
    let current_maint = MaintainersRegistry::load_from_workspace_nofollow_with_blake3(workspace)
        .map_err(|e| {
            format!("POLICY_TAMPER_DETECTED: failed reloading `_genesis/maintainers.toml`: {e}")
        })?;
    let current = GovernanceDigestBinding::from_loaded(
        current_lock.as_ref(),
        current_maint.as_ref().map(|(_, d)| *d),
    );
    if current != *expected {
        return Err(
            "POLICY_TAMPER_DETECTED: GOVERNANCE_CHANGED_SINCE_REVIEW (`policy.lock.json` or `_genesis/maintainers.toml` changed while waiting for PIN confirmation)"
                .to_string(),
        );
    }
    Ok(())
}

/// Re-verify staged ADR file paths, Git index blobs, `BLAKE3` contents, governance lockfile /
/// maintainers digests, and DB symlink status after `/dev/tty` PIN confirmation, returning the
/// verified in-memory raw items ready for single-pass stamping without any further disk reads.
pub(crate) fn verify_staged_adrs_and_governance_post_pin(
    workspace: &Path,
    db_path: &Path,
    reviewed_entries: &[PreStampStagedEntry],
    expected_gov: &GovernanceDigestBinding,
) -> Result<Vec<StagedAdrRawItem>, String> {
    verify_governance_and_db_unchanged_post_pin(workspace, Some(db_path), expected_gov)?;
    let current_items = collect_staged_adrs_raw_verified(workspace)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: STAGED_ADR_CHANGED_SINCE_REVIEW: {e}"))?;
    if current_items.len() != reviewed_entries.len() {
        return Err(
            "POLICY_TAMPER_DETECTED: STAGED_ADR_CHANGED_SINCE_REVIEW (set of staged ADR files changed during review)"
                .to_string(),
        );
    }
    for (reviewed, current) in reviewed_entries.iter().zip(current_items.iter()) {
        if reviewed.raw_item.relative_path != current.relative_path
            || !constant_time_eq(
                reviewed.raw_item.raw_blake3.as_bytes(),
                current.raw_blake3.as_bytes(),
            )
        {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: STAGED_ADR_CHANGED_SINCE_REVIEW (`{}` changed between review card display and PIN confirmation)",
                reviewed.raw_item.relative_path
            ));
        }
    }
    Ok(current_items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::adr_stamp_preflight::preflight_and_lint_staged_adrs;
    use cortex_core::db::code_search::upsert_scip_meta_for_namespace;
    use cortex_core::db::{
        EventsStore, GovernanceEventRecord, upsert_scip_relationship_for_namespace,
        upsert_scip_symbol_for_namespace,
    };
    use cortex_core::{AuditLedgerInput, AuditLedgerStore, ScipRelationship, ScipSymbol, SqlitePool};
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "cx-rcard-{tag}-{}-{}",
                std::process::id(),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn git(repo: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@local")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@local")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn stamp_and_decide_review_cards_escape_controls_and_surface_blast_radius_and_conflicts() {
        let tmp = TempDir::new("render");
        let ws = tmp.path().join("ws");
        let db_dir = tmp.path().join("db");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("crates/auth")).unwrap();
        fs::create_dir_all(ws.join("crates/api")).unwrap();
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(&db_dir).unwrap();
        git(&ws, &["init", "-q", "-b", "main"]);
        git(&ws, &["config", "commit.gpgsign", "false"]);

        fs::write(ws.join("crates/auth/session.rs"), "pub fn verify_session() {}\n").unwrap();
        fs::write(ws.join("crates/api/login.rs"), "pub fn handle_login() {}\n").unwrap();
        fs::write(
            ws.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\nidentity:\n  profile: \"Test\"\n  primary_language: \"en\"\nexpertise_map:\n  mastery: []\n  active_growth: []\n  guardian_watch: []\naxioms:\n  - id: \"AX-001\"\n    statement: \"Enforce tenant_id OIDC session verification across auth handlers.\"\n    reversibility: \"one_way_door\"\n    weight: 0.98\n    review_horizon_days: 180\n",
        )
        .unwrap();

        let prior_body = "## Context\nAuth policy.\n\n## Decision\nSession token validation must time out after 500ms.\n\n## Alternatives\nLonger.\n\n## Consequences\nFast.\n\n## Steelman\nChecked.\n";
        let prior_hash = blake3::hash(prior_body.trim().as_bytes()).to_hex().to_string();
        fs::write(
            ws.join("docs/adr/ADR-20261222-AAA111.md"),
            format!(
                "---\nuid: ADR-20261222-AAA111\ntitle: Prior Auth Timeout\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\nstamped_blake3: {prior_hash}\n---\n\n{prior_body}"
            ),
        )
        .unwrap();
        git(&ws, &["add", "."]);
        git(&ws, &["commit", "-q", "-m", "seed"]);
        let head_sha = git(&ws, &["rev-parse", "HEAD"]);

        let db_path = db_dir.join("cortex.sqlite");
        let code_db = db_dir.join("cortex_code.sqlite");
        let events_db = db_dir.join("events.sqlite");
        let ns = "ws:test-rcard";

        {
            let code_pool = SqlitePool::open_code(&code_db, 1).unwrap();
            let conn = code_pool.acquire().unwrap();
            upsert_scip_meta_for_namespace(&conn, ns, "0.4.0", &head_sha, "2026-12-22T10:00:00Z")
                .unwrap();
            let dst = "scip demo 1.0 auth/verify_session().";
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "crates/auth/session.rs".into(),
                    symbol: dst.into(),
                    kind: "Function".into(),
                    display_name: "verify_session".into(),
                    doc_summary: None,
                },
            )
            .unwrap();
            for (fp, sym, dn, kind) in [
                ("crates/api/login.rs", "scip demo 1.0 api/handle_login().", "handle_login", "Function"),
                ("crates/api/noise.rs", "scip demo 1.0 api/noise_field.", "noise_field", "Field"),
            ] {
                upsert_scip_symbol_for_namespace(
                    &conn,
                    ns,
                    Sensitivity::Shareable,
                    &ScipSymbol {
                        file_path: fp.into(),
                        symbol: sym.into(),
                        kind: kind.into(),
                        display_name: dn.into(),
                        doc_summary: None,
                    },
                )
                .unwrap();
                upsert_scip_relationship_for_namespace(
                    &conn,
                    ns,
                    &ScipRelationship {
                        src_file_path: fp.into(),
                        src_symbol: sym.into(),
                        dst_file_path: "crates/auth/session.rs".into(),
                        dst_symbol: dst.into(),
                        rel_kind: "CALLS".into(),
                    },
                )
                .unwrap();
            }
        }
        {
            let ev = EventsStore::open(&events_db).unwrap();
            ev.record_governance_event(&GovernanceEventRecord {
                event_id: "EV-SM-1".into(),
                namespace: ns.into(),
                harness: "mcp".into(),
                event_kind: "steelman_challenge".into(),
                decision: "one_way_door".into(),
                exit_code: 0,
                rule_or_uid: Some("ADR-20261222-BBB222".into()),
                detail_json: "{}".into(),
                created_at: "2026-12-22T10:05:00Z".into(),
            })
            .unwrap();
        }

        let draft_rel = "docs/adr/ADR-20261222-BBB222.md";
        fs::write(
            ws.join(draft_rel),
            "---\nuid: ADR-20261222-BBB222\ntitle: \"Updated Auth Session Timeout\"\nepistemic_status: PROVISIONAL\nreversibility: one_way_door\npath_globs:\n  - \"crates/auth/**\"\n  - \"crates/missing/**\"\n---\n\n## Context\nAdjust OIDC tenant_id checks.\n\n## Decision\nSession token validation must time out after 2000ms.\x1b_APC_SMUGGLE\n\n## Steelman\nChecked burst latency.\n",
        )
        .unwrap();
        git(&ws, &["add", draft_rel]);

        let entries = preflight_and_lint_staged_adrs(&ws, None, None, "2026-12-22T10:10:00Z")
            .expect("preflight succeeds");
        let (summary, lines) = build_stamp_review_card_lines(
            &ws,
            &db_path,
            ns,
            &entries,
            None,
            false,
            "2026-12-22T10:10:00Z",
        );
        let card = lines.join("\n");
        assert!(summary.contains("ADR-20261222-BBB222"), "{summary}");
        assert!(card.contains("shareable (default — visible to cloud_llm"), "{card}");
        assert!(card.contains("ADR_OMITTED_SENSITIVITY"), "{card}");
        assert!(card.contains("crates/auth/** (1 file(s))"), "{card}");
        assert!(card.contains("crates/missing/** (0 files — DEAD GLOB!)"), "{card}");
        assert!(card.contains("ADR-20261222-AAA111"), "{card}");
        assert!(card.contains("UNIT PARAMETER CONFLICTS"), "{card}");
        assert!(card.contains("AX-001"), "{card}");
        assert!(card.contains("1 incoming caller(s) across 1 file(s)"), "{card}");
        assert!(card.contains("Steelman provenance: VERIFIED"), "{card}");
        assert!(card.contains("MISSING ONE-WAY-DOOR SECTIONS"), "{card}");
        assert!(card.contains("<U+001B>_APC_SMUGGLE"), "{card}");
        assert!(!card.contains('\x1b'), "raw ESC must never appear in card");

        // `cortex decide` card defaults to `local_only`, escapes OSC title, and flags advisory when UID unmatched.
        let (_dec_sum, dec_lines) = build_decide_review_card_lines(
            &ws,
            Some(&db_path),
            ns,
            Some("ADR-20261222-DEC999"),
            "Enforce TLS\x1b]0;spoof",
            "path_globs: [\"crates/auth/**\"]\nBody text.",
            Reversibility::OneWayDoor,
            Sensitivity::LocalOnly,
            "local_human_tty",
            "2026-12-22T10:10:00Z",
        );
        let dec_card = dec_lines.join("\n");
        assert!(dec_card.contains("local_only (default — hidden from cloud_llm"), "{dec_card}");
        assert!(dec_card.contains("crates/auth/** (1 file(s))"), "{dec_card}");
        assert!(dec_card.contains("<U+001B>]0;spoof"), "{dec_card}");
        assert!(!dec_card.contains('\x1b'));
        assert!(dec_card.contains("FOUND recent workspace challenge"), "{dec_card}");
    }

    #[test]
    fn steelman_provenance_handles_audit_ledger_only_db_and_absent_db() {
        let tmp = TempDir::new("prov");
        let missing = tmp.path().join("absent.sqlite");
        assert_eq!(
            lookup_steelman_provenance_readonly(
                Some(&missing),
                "ws:1",
                Some("ADR-1"),
                "2026-12-22T10:00:00Z",
                current_euid(),
            ),
            SteelmanProvenanceStatus::NotRecorded
        );

        let audit_only = tmp.path().join("events.sqlite");
        {
            let store = AuditLedgerStore::open(&audit_only).unwrap();
            store
                .append_entry(&AuditLedgerInput {
                    entry_id: "AUD-1".into(),
                    actor: "local_human_tty".into(),
                    action: "STEELMAN_CHALLENGE".into(),
                    target_uid: Some("ADR-20261222-AUD001".into()),
                    namespace: "ws:1".into(),
                    detail_json: "{}".into(),
                    created_at: "2026-12-22T09:00:00Z".into(),
                })
                .unwrap();
        }
        assert!(matches!(
            lookup_steelman_provenance_readonly(
                Some(&audit_only),
                "ws:1",
                Some("ADR-20261222-AUD001"),
                "2026-12-22T10:00:00Z",
                current_euid(),
            ),
            SteelmanProvenanceStatus::VerifiedUid { .. }
        ));
    }

    #[test]
    fn post_pin_toctou_detects_staged_blob_change_and_governance_creation() {
        let tmp = TempDir::new("toctou");
        let ws = tmp.path().join("ws");
        let db = tmp.path().join("cortex.sqlite");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        git(&ws, &["init", "-q", "-b", "main"]);
        git(&ws, &["config", "commit.gpgsign", "false"]);

        let rel = "docs/adr/ADR-20261222-TOC001.md";
        fs::write(
            ws.join(rel),
            "---\nuid: ADR-20261222-TOC001\ntitle: Orig\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\nSafe.\n",
        )
        .unwrap();
        git(&ws, &["add", rel]);

        let entries = preflight_and_lint_staged_adrs(&ws, None, None, "2026-12-22T10:00:00Z")
            .expect("preflight");
        let gov = GovernanceDigestBinding::from_loaded(None, None);
        // Unchanged passes cleanly.
        assert!(verify_staged_adrs_and_governance_post_pin(&ws, &db, &entries, &gov).is_ok());

        // Mutating staged ADR fails closed with STAGED_ADR_CHANGED_SINCE_REVIEW.
        fs::write(
            ws.join(rel),
            "---\nuid: ADR-20261222-TOC001\ntitle: Swapped\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\nEvil.\n",
        )
        .unwrap();
        git(&ws, &["add", rel]);
        let err = verify_staged_adrs_and_governance_post_pin(&ws, &db, &entries, &gov)
            .expect_err("staged mutation must abort");
        assert!(err.contains("STAGED_ADR_CHANGED_SINCE_REVIEW"), "{err}");

        // Creating `_genesis/maintainers.toml` mid-review fails closed with GOVERNANCE_CHANGED_SINCE_REVIEW.
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n[[maintainers]]\nid = \"alice\"\nrole = \"security\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForToctouTest00000000000000000000000\"\n",
        )
        .unwrap();
        let gov_err = verify_governance_and_db_unchanged_post_pin(&ws, Some(&db), &gov)
            .expect_err("governance creation must abort");
        assert!(gov_err.contains("GOVERNANCE_CHANGED_SINCE_REVIEW"), "{gov_err}");

        // Swapping an ancestor directory of `--db` to a symlink mid-review MUST fail closed.
        let real_dir = tmp.path().join("real_db_dir");
        let link_dir = tmp.path().join("link_db_dir");
        fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, &link_dir).unwrap();
        let ws_clean = tmp.path().join("ws_clean");
        fs::create_dir_all(&ws_clean).unwrap();
        let linked_db = link_dir.join("cortex.sqlite");
        let sym_err = verify_governance_and_db_unchanged_post_pin(&ws_clean, Some(&linked_db), &gov)
            .expect_err("ancestor DB symlink swap must abort");
        assert!(sym_err.contains("POLICY_TAMPER_DETECTED"), "{sym_err}");
    }

    #[test]
    fn review_card_covers_omitted_reversibility_stale_scip_local_only_batch_and_non_ascii() {
        let tmp = TempDir::new("rcard-extras");
        let ws = tmp.path().join("ws");
        let db_dir = tmp.path().join("db");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(&db_dir).unwrap();
        git(&ws, &["init", "-q", "-b", "main"]);
        git(&ws, &["config", "commit.gpgsign", "false"]);
        fs::write(ws.join("src/lib.rs"), "pub fn init() {}\n").unwrap();
        git(&ws, &["add", "."]);
        git(&ws, &["commit", "-q", "-m", "seed"]);

        let db_path = db_dir.join("cortex.sqlite");
        let code_db = db_dir.join("cortex_code.sqlite");
        let ns = "ws:rcard-extras";
        {
            let code_pool = SqlitePool::open_code(&code_db, 1).unwrap();
            let conn = code_pool.acquire().unwrap();
            // Seed a stale commit_sha != HEAD so SCIP blast radius degrades to `stale_skipped`.
            upsert_scip_meta_for_namespace(
                &conn,
                ns,
                "0.4.0",
                "0000000000000000000000000000000000000000",
                "2026-12-22T08:00:00Z",
            )
            .unwrap();
        }

        // 1. Omitted `reversibility:` + missing `## Steelman` + explicit `sensitivity: local_only`.
        let rel1 = "docs/adr/ADR-20261222-LOC001.md";
        fs::write(
            ws.join(rel1),
            "---\nuid: ADR-20261222-LOC001\ntitle: Private Key Handling\nepistemic_status: PROVISIONAL\nsensitivity: local_only\npath_globs:\n  - \"src/**\"\n---\n\n## Context\nCtx.\n\n## Decision\nKeep local.\n\n## Alternatives\nAlt.\n\n## Consequences\nCons.\n",
        )
        .unwrap();
        // 2. Non-ASCII filename staged alongside to exercise `-c core.quotePath=false` + multi-ADR batching.
        let rel2 = "docs/adr/ADR-20261222-ÇÖÜ002.md";
        fs::write(
            ws.join(rel2),
            "---\nuid: ADR-20261222-UNI002\ntitle: Unicode Filename\nepistemic_status: PROVISIONAL\nreversibility: two_way_door\nsensitivity: shareable\n---\n\n## Decision\nOk.\n",
        )
        .unwrap();
        git(&ws, &["add", rel1, rel2]);

        let entries = preflight_and_lint_staged_adrs(&ws, None, None, "2026-12-22T10:10:00Z")
            .expect("preflight batch with non-ASCII path succeeds");
        assert_eq!(entries.len(), 2);

        let (summary, lines) = build_stamp_review_card_lines(
            &ws,
            &db_path,
            ns,
            &entries,
            None,
            false,
            "2026-12-22T10:10:00Z",
        );
        let card = lines.join("\n");
        assert!(summary.contains("2 ADR(s)"), "{summary}");
        assert!(card.contains("=== Staged ADR 1/2 ==="), "{card}");
        assert!(card.contains("=== Staged ADR 2/2 ==="), "{card}");
        assert!(card.contains("local_only (hidden from cloud_llm harnesses)"), "{card}");
        assert!(
            card.contains("Steelman provenance: WARNING — no events.sqlite record AND no ## Steelman section found"),
            "omitted reversibility without ## Steelman MUST show WARNING: {card}"
        );
        assert!(card.contains("SCIP 1-hop blast radius: skipped (stale_skipped:"), "{card}");
        assert!(card.contains("ADR-20261222-UNI002"), "{card}");
        assert!(card.contains(REVIEW_CLOSING_FENCE), "{card}");
        assert!(card.contains(crate::fmt::REVIEW_GUTTER), "{card}");
        assert!(!card.contains('\x1b'));
    }

    #[test]
    fn review_card_renders_depends_on_and_escapes_hygiene_warnings_losslessly() {
        let tmp = TempDir::new("rcard-hygiene");
        let ws = tmp.path().join("ws");
        let db_dir = tmp.path().join("db");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(&db_dir).unwrap();
        git(&ws, &["init", "-q", "-b", "main"]);
        git(&ws, &["config", "commit.gpgsign", "false"]);
        fs::write(ws.join("README.md"), "seed\n").unwrap();
        git(&ws, &["add", "."]);
        git(&ws, &["commit", "-q", "-m", "seed"]);

        let rel = "docs/adr/ADR-20261226-HYG001.md";
        let big = format!(
            "---\nuid: ADR-20261226-HYG001\ntitle: Hygiene Card\nepistemic_status: PROVISIONAL\nreversibility: one_way_door\nsensitivity: shareable\ndepends_on:\n  - ADR-0001\n---\n\n## Context\nCtx.\n\n## Decision\n{}\n\n## Alternatives Considered\nNone.\n\n## Consequences\nOk.\n\n## Steelman Coverage\nOk.\n",
            "x".repeat(9000)
        );
        fs::write(ws.join(rel), big).unwrap();
        git(&ws, &["add", rel]);
        let mut entries =
            preflight_and_lint_staged_adrs(&ws, None, None, "2026-12-26T12:00:00Z").unwrap();
        entries[0]
            .hygiene_warnings
            .push(("TEST_ESC".into(), "unsafe \x1b[31mred\x1b[0m text".into()));

        let (_summary, lines) = build_stamp_review_card_lines(
            &ws,
            &db_dir.join("cortex.sqlite"),
            "ws:rcard-hyg",
            &entries,
            None,
            false,
            "2026-12-26T12:00:00Z",
        );
        let card = lines.join("\n");
        assert!(card.contains("depends_on: ADR-0001"), "{card}");
        assert!(card.contains("WARN [ADR_BODY_SIZE_BLOAT]"), "{card}");
        assert!(card.contains("WARN [TEST_ESC]"), "{card}");
        assert!(card.contains("<U+001B>"), "ESC must be losslessly escaped: {card}");
        assert!(!card.contains('\x1b'), "raw ESC leaked into /dev/tty card: {card}");
    }
}
