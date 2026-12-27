//! Vanilla unsealed Nygard / `adr-tools` / MADR 2–4 drift checks for `cortex adr health --vanilla`.

#![forbid(unsafe_code)]

use super::citations::{
    extract_all_body_non_fenced_lines, extract_anchored_file_citation,
    for_each_inline_backtick_span, workspace_file_or_module_split_exists,
};
use super::glob_hygiene::{TrackedFilesIndex, find_dead_path_globs_indexed};
use super::workspace_files::{
    AdrReadFailure, WorkspaceContext, path_exists_under_ws_nofollow, path_is_secret_or_git,
};
use super::{
    AdrHealthConfig, AdrHealthError, AdrHealthFinding, AdrHealthReport, AdrHealthSeverity,
    AdrHealthSummary, CODE_ADR_BROKEN_FILE_CITATION, CODE_ADR_BROKEN_STAMP,
    CODE_ADR_DEAD_PATH_GLOBS, DbSyncStatus, ScipHealthStatus,
};
use crate::adr_registry::{
    AdrLintSeverity, MAX_ADR_FILE_BYTES, PROMPT_INJECTION_PATTERNS, is_forbidden_bidi_or_zw_char,
};
use crate::adr_registry_local::{LocalAdrLintContext, lint_local_adr_markdown_with_parsed};
use crate::adr_vanilla::{VanillaAdrStatus, VanillaParsedAdr, parse_vanilla_adr};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const CODE_ADR_VANILLA_DUPLICATE_PREFIX: &str = "ADR_VANILLA_DUPLICATE_PREFIX";
pub const CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK: &str = "ADR_VANILLA_BROKEN_RELATIVE_LINK";
pub const CODE_ADR_VANILLA_STATUS_DRIFT: &str = "ADR_VANILLA_STATUS_DRIFT";
pub const CODE_ADR_VANILLA_INVALID_DATE: &str = "ADR_VANILLA_INVALID_DATE";

const MAX_ITEMS_PER_FINDING: usize = 10;

fn check_raw_security_lines(raw: &str, rel_path: &str) -> Vec<String> {
    let mut errs = Vec::new();
    for (byte_idx, ch) in raw.char_indices() {
        if is_forbidden_bidi_or_zw_char(byte_idx, ch) {
            errs.push(format!(
                "FORBIDDEN_UNICODE_CONTROL: forbidden bidi/zero-width U+{:04X} in `{rel_path}`",
                ch as u32
            ));
            break;
        }
    }
    for (idx, line) in raw.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        for pat in PROMPT_INJECTION_PATTERNS {
            if lower.contains(pat) {
                errs.push(format!(
                    "PROMPT_INJECTION_DETECTED: line {} matched `{pat}`",
                    idx + 1
                ));
                break;
            }
        }
    }
    errs
}

fn push_redacted_or_full_security_error(
    findings: &mut Vec<AdrHealthFinding>,
    strictly_local: bool,
    is_local_only: bool,
    rel_path: &str,
    uid: Option<String>,
    code_summary: &str,
    full_msg: String,
) {
    let redact = !strictly_local && is_local_only;
    findings.push(AdrHealthFinding {
        code: CODE_ADR_BROKEN_STAMP.to_string(),
        severity: AdrHealthSeverity::Error,
        uid: if redact { None } else { uid },
        related_uid: None,
        path: (!redact).then(|| rel_path.to_string()),
        message: if redact {
            format!("local ADR integrity check failed (codes: {code_summary}); details redacted under cloud_llm")
        } else {
            full_msg
        },
    });
}

fn has_rfc3986_scheme(target: &str) -> bool {
    let Some((scheme, _)) = target.split_once(':') else {
        return false;
    };
    let bytes = scheme.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn strip_markdown_link_dest(raw_dest: &str) -> &str {
    let trimmed = raw_dest.trim();
    if let Some(rest) = trimmed.strip_prefix('<')
        && let Some(end) = rest.find('>')
    {
        return rest[..end].trim();
    }
    let mut end = trimmed.len();
    for (idx, ch) in trimmed.char_indices() {
        if ch.is_whitespace() {
            end = idx;
            break;
        }
    }
    trimmed[..end].trim()
}

fn extract_markdown_link_targets_from_line(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let run = i - start;
            let mut found = None;
            let mut scan = i;
            while scan < bytes.len() {
                if bytes[scan] == b'`' {
                    let cs = scan;
                    while scan < bytes.len() && bytes[scan] == b'`' {
                        scan += 1;
                    }
                    if scan - cs == run {
                        found = Some(scan);
                        break;
                    }
                } else {
                    scan += 1;
                }
            }
            if let Some(end) = found {
                i = end;
            } else {
                break;
            }
            continue;
        }
        if bytes[i] == b']' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            let mut depth = 1usize;
            let start = i + 2;
            let mut j = start;
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'\\' if j + 1 < bytes.len() => j += 2,
                    b'(' => {
                        depth += 1;
                        j += 1;
                    }
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        j += 1;
                    }
                    _ => j += 1,
                }
            }
            if depth == 0 && j > start {
                let raw = strip_markdown_link_dest(&line[start..j]);
                if !raw.is_empty() {
                    out.push(raw.to_string());
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

enum RelativeLinkResolution {
    Skip,
    EscapesWorkspace,
    InWorkspace(String),
}

fn resolve_relative_link_lexically(adr_rel_path: &str, raw_target: &str) -> RelativeLinkResolution {
    let before_hash = raw_target.split('#').next().unwrap_or("");
    let before_query = before_hash.split('?').next().unwrap_or("").trim();
    if before_query.is_empty()
        || before_query.starts_with("//")
        || has_rfc3986_scheme(before_query)
    {
        return RelativeLinkResolution::Skip;
    }
    let Some(decoded) = percent_decode(before_query) else {
        return RelativeLinkResolution::EscapesWorkspace;
    };
    if decoded.contains('\0') || decoded.contains('\\') {
        return RelativeLinkResolution::EscapesWorkspace;
    }
    let mut segs: Vec<String> = if decoded.starts_with('/') {
        Vec::new()
    } else {
        adr_rel_path
            .rsplit_once('/')
            .map(|(dir, _)| dir.split('/').map(ToOwned::to_owned).collect())
            .unwrap_or_default()
    };
    for part in decoded.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if segs.pop().is_none() {
                    return RelativeLinkResolution::EscapesWorkspace;
                }
            }
            other => segs.push(other.to_string()),
        }
    }
    if segs.is_empty() {
        return RelativeLinkResolution::Skip;
    }
    let rel = segs.join("/");
    if path_is_secret_or_git(&rel) {
        return RelativeLinkResolution::Skip;
    }
    RelativeLinkResolution::InWorkspace(rel)
}

fn check_vanilla_duplicate_prefixes(
    docs: &[&VanillaParsedAdr],
    findings: &mut Vec<AdrHealthFinding>,
) {
    let mut groups: BTreeMap<(String, u64), Vec<&str>> = BTreeMap::new();
    for doc in docs {
        let Some(prefix) = doc.numeric_prefix else {
            continue;
        };
        let parent = doc
            .rel_path
            .rsplit_once('/')
            .map(|(d, _)| d.to_string())
            .unwrap_or_default();
        groups.entry((parent, prefix)).or_default().push(&doc.rel_path);
    }
    for ((_dir, num), mut paths) in groups {
        if paths.len() <= 1 {
            continue;
        }
        paths.sort();
        findings.push(AdrHealthFinding {
            code: CODE_ADR_VANILLA_DUPLICATE_PREFIX.to_string(),
            severity: AdrHealthSeverity::Warning,
            uid: None,
            related_uid: None,
            path: Some(paths[0].to_string()),
            message: format!(
                "duplicate sequential ADR number prefix `{num}` shared by multiple files: {}",
                paths.join(", ")
            ),
        });
    }
}

fn check_vanilla_broken_links_for_doc(
    doc: &VanillaParsedAdr,
    ws_ctx: &WorkspaceContext,
    expected_euid: u32,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let mut broken: BTreeSet<String> = BTreeSet::new();
    for line in extract_all_body_non_fenced_lines(&doc.body) {
        for target in extract_markdown_link_targets_from_line(line) {
            match resolve_relative_link_lexically(&doc.rel_path, &target) {
                RelativeLinkResolution::Skip => {}
                RelativeLinkResolution::EscapesWorkspace => {
                    broken.insert(target);
                }
                RelativeLinkResolution::InWorkspace(rel) => {
                    if !path_exists_under_ws_nofollow(&ws_ctx.canon_ws_root, &rel, expected_euid) {
                        broken.insert(target);
                    }
                }
            }
        }
    }
    if !broken.is_empty() {
        let shown: Vec<String> = broken.iter().take(MAX_ITEMS_PER_FINDING).cloned().collect();
        let extra = broken.len().saturating_sub(shown.len());
        let suffix = if extra > 0 {
            format!(" (+{extra} more)")
        } else {
            String::new()
        };
        findings.push(AdrHealthFinding {
            code: CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK.to_string(),
            severity: AdrHealthSeverity::Warning,
            uid: doc.uid.clone(),
            related_uid: None,
            path: Some(doc.rel_path.clone()),
            message: format!("broken relative link(s): {}{suffix}", shown.join(", ")),
        });
    }
}

struct KnownTargetRef {
    rel_path: String,
    uid: Option<String>,
    numeric_prefix: Option<u64>,
}

fn resolve_status_ref_target<'a>(
    src: &VanillaParsedAdr,
    sref: &crate::adr_vanilla::VanillaStatusRef,
    docs: &[&'a VanillaParsedAdr],
    extra_targets: &[KnownTargetRef],
) -> Option<Option<&'a VanillaParsedAdr>> {
    if let Some(ref link) = sref.relative_link
        && let RelativeLinkResolution::InWorkspace(rel) =
            resolve_relative_link_lexically(&src.rel_path, link)
    {
        if let Some(found) = docs.iter().find(|d| d.rel_path.eq_ignore_ascii_case(&rel)) {
            return Some(Some(*found));
        }
        if extra_targets
            .iter()
            .any(|t| t.rel_path.eq_ignore_ascii_case(&rel))
        {
            return Some(None);
        }
    }
    if let Some(ref uid_ref) = sref.uid_ref {
        if let Some(found) = docs.iter().find(|d| {
            d.uid
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case(uid_ref))
                || Path::new(&d.rel_path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|st| st.eq_ignore_ascii_case(uid_ref))
        }) {
            return Some(Some(*found));
        }
        if extra_targets.iter().any(|t| {
            t.uid
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case(uid_ref))
                || Path::new(&t.rel_path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|st| st.eq_ignore_ascii_case(uid_ref))
        }) {
            return Some(None);
        }
    }
    if let Some(num) = sref.numeric_ref {
        if let Some(found) = docs.iter().find(|d| d.numeric_prefix == Some(num)) {
            return Some(Some(*found));
        }
        if extra_targets.iter().any(|t| t.numeric_prefix == Some(num)) {
            return Some(None);
        }
    }
    None
}

fn check_vanilla_status_drift(
    docs: &[&VanillaParsedAdr],
    extra_targets: &[KnownTargetRef],
    findings: &mut Vec<AdrHealthFinding>,
) {
    for &doc in docs {
        if doc.yaml_body_status_contradiction {
            findings.push(AdrHealthFinding {
                code: CODE_ADR_VANILLA_STATUS_DRIFT.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: doc.uid.clone(),
                related_uid: None,
                path: Some(doc.rel_path.clone()),
                message: "frontmatter `status:` contradicts `## Status` history".to_string(),
            });
        }
        if doc.status == VanillaAdrStatus::Superseded {
            for sref in &doc.superseded_by_refs {
                if resolve_status_ref_target(doc, sref, docs, extra_targets).is_none() {
                    findings.push(AdrHealthFinding {
                        code: CODE_ADR_VANILLA_STATUS_DRIFT.to_string(),
                        severity: AdrHealthSeverity::Warning,
                        uid: doc.uid.clone(),
                        related_uid: sref.uid_ref.clone(),
                        path: Some(doc.rel_path.clone()),
                        message: format!(
                            "superseded ADR references missing replacement target `{}`",
                            sref.raw_label
                        ),
                    });
                }
            }
        }
        if doc.status == VanillaAdrStatus::Accepted {
            for sref in &doc.supersedes_refs {
                if let Some(Some(target)) = resolve_status_ref_target(doc, sref, docs, extra_targets)
                    && target.rel_path != doc.rel_path
                    && target.status == VanillaAdrStatus::Accepted
                {
                    findings.push(AdrHealthFinding {
                        code: CODE_ADR_VANILLA_STATUS_DRIFT.to_string(),
                        severity: AdrHealthSeverity::Warning,
                        uid: target.uid.clone(),
                        related_uid: doc.uid.clone(),
                        path: Some(target.rel_path.clone()),
                        message: format!(
                            "ADR is still marked `Accepted` although `{}` declares `Supersedes` targeting it",
                            doc.rel_path
                        ),
                    });
                }
            }
        }
    }
}

fn check_vanilla_citations_and_globs(
    doc: &VanillaParsedAdr,
    ws_ctx: &WorkspaceContext,
    tracked_index: &TrackedFilesIndex<'_>,
    expected_euid: u32,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let mut broken_cites: BTreeSet<String> = BTreeSet::new();
    for line in extract_all_body_non_fenced_lines(&doc.body) {
        for_each_inline_backtick_span(line, |span| {
            let Some(candidate) = extract_anchored_file_citation(span, ws_ctx) else {
                return;
            };
            if !workspace_file_or_module_split_exists(
                &candidate,
                &ws_ctx.canon_ws_root,
                expected_euid,
            ) {
                broken_cites.insert(candidate);
            }
        });
    }
    if !broken_cites.is_empty() {
        let shown: Vec<String> = broken_cites
            .iter()
            .take(MAX_ITEMS_PER_FINDING)
            .cloned()
            .collect();
        let extra = broken_cites.len().saturating_sub(shown.len());
        let suffix = if extra > 0 {
            format!(" (+{extra} more)")
        } else {
            String::new()
        };
        findings.push(AdrHealthFinding {
            code: CODE_ADR_BROKEN_FILE_CITATION.to_string(),
            severity: AdrHealthSeverity::Warning,
            uid: doc.uid.clone(),
            related_uid: None,
            path: Some(doc.rel_path.clone()),
            message: format!("broken file citation(s): {}{suffix}", shown.join(", ")),
        });
    }

    if !doc.path_globs.is_empty() {
        let dead = find_dead_path_globs_indexed(
            &doc.path_globs,
            &doc.exclude_path_globs,
            tracked_index,
            &ws_ctx.canon_ws_root,
            expected_euid,
        );
        if !dead.is_empty() {
            let shown: Vec<String> = dead.iter().take(MAX_ITEMS_PER_FINDING).cloned().collect();
            let extra = dead.len().saturating_sub(shown.len());
            let suffix = if extra > 0 {
                format!(" (+{extra} more)")
            } else {
                String::new()
            };
            findings.push(AdrHealthFinding {
                code: CODE_ADR_DEAD_PATH_GLOBS.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: doc.uid.clone(),
                related_uid: None,
                path: Some(doc.rel_path.clone()),
                message: format!(
                    "path_globs match 0 workspace files: {}{suffix}",
                    shown.join(", ")
                ),
            });
        }
    }
}

struct VanillaScanPartition {
    docs: Vec<VanillaParsedAdr>,
    extra_known_targets: Vec<KnownTargetRef>,
    active_sealed_adrs: usize,
    provisional_adrs: usize,
    vanilla_adrs: usize,
    superseded_or_deprecated_adrs: usize,
    local_only_skipped_adrs: usize,
}

fn classify_cortex_keyed_in_vanilla(
    raw: &str,
    rel_path: &str,
    parsed: &VanillaParsedAdr,
    lint_ctx: &LocalAdrLintContext<'_>,
    strictly_local: bool,
    part: &mut VanillaScanPartition,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let cortex_local_only = parsed.inspection.explicit_local_only
        || parsed.inspection.explicit_sensitivity_value.is_none();
    let (lint_rep, _) = lint_local_adr_markdown_with_parsed(raw, rel_path, lint_ctx);
    let orphan_sealing = parsed.inspection.has_sealing_keys
        && lint_rep.claimed_epistemic_status != Some(crate::schema::EpistemicStatus::HumanVerified);
    if !lint_rep.ok || orphan_sealing {
        let mut details: Vec<String> = lint_rep
            .findings
            .iter()
            .filter(|f| f.severity == AdrLintSeverity::Error)
            .map(|f| format!("[{}] {}", f.code, f.message))
            .collect();
        if orphan_sealing {
            details.push(
                "[ORPHAN_SEALING_KEY] CORTEX sealing key present without verified `epistemic_status: HUMAN_VERIFIED`"
                    .to_string(),
            );
        }
        push_redacted_or_full_security_error(
            findings,
            strictly_local,
            cortex_local_only,
            rel_path,
            parsed.uid.clone().or_else(|| parsed.inspection.raw_uid.clone()),
            "ADR_BROKEN_STAMP",
            details.join("; "),
        );
    }
    if !strictly_local && cortex_local_only {
        part.local_only_skipped_adrs += 1;
        return;
    }
    part.extra_known_targets.push(KnownTargetRef {
        rel_path: rel_path.to_string(),
        uid: parsed.uid.clone().or_else(|| parsed.inspection.raw_uid.clone()),
        numeric_prefix: parsed.numeric_prefix,
    });
    if !orphan_sealing && parsed.inspection.claimed_provisional && !parsed.inspection.claimed_sealed
    {
        part.provisional_adrs += 1;
    } else if lint_rep.ok
        && !orphan_sealing
        && lint_rep.claimed_epistemic_status == Some(crate::schema::EpistemicStatus::HumanVerified)
    {
        part.active_sealed_adrs += 1;
    }
}

fn classify_vanilla_raw_files(
    ws_ctx: &WorkspaceContext,
    config: &AdrHealthConfig,
    strictly_local: bool,
    findings: &mut Vec<AdrHealthFinding>,
) -> VanillaScanPartition {
    let mut part = VanillaScanPartition {
        docs: Vec::new(),
        extra_known_targets: Vec::new(),
        active_sealed_adrs: 0,
        provisional_adrs: 0,
        vanilla_adrs: 0,
        superseded_or_deprecated_adrs: 0,
        local_only_skipped_adrs: 0,
    };
    let lint_ctx = LocalAdrLintContext {
        maintainers: ws_ctx.maintainers.as_ref(),
        policy_lock: ws_ctx.policy_lock.as_ref(),
        now_iso: &config.now_iso,
    };
    for file in &ws_ctx.adr_files {
        let raw = match &file.content {
            Ok(s) => s,
            Err(AdrReadFailure::SizeLimitExceeded(sz)) => {
                push_redacted_or_full_security_error(
                    findings,
                    strictly_local,
                    true,
                    &file.rel_path,
                    None,
                    "ADR_SIZE_LIMIT_EXCEEDED",
                    format!(
                        "ADR_SIZE_LIMIT_EXCEEDED: file ({sz} B) exceeds {MAX_ADR_FILE_BYTES} B limit"
                    ),
                );
                continue;
            }
            Err(AdrReadFailure::InvalidUtf8OrNul(err_msg)) => {
                push_redacted_or_full_security_error(
                    findings,
                    strictly_local,
                    true,
                    &file.rel_path,
                    None,
                    "INVALID_ENCODING",
                    err_msg.clone(),
                );
                continue;
            }
        };
        let parsed = parse_vanilla_adr(raw, &file.rel_path);
        // Check unclosed frontmatter FIRST (always fail closed + redacted under `cloud_llm`).
        if parsed.inspection.unclosed_frontmatter {
            push_redacted_or_full_security_error(
                findings,
                strictly_local,
                true,
                &file.rel_path,
                None,
                "UNCLOSED_FRONTMATTER",
                "INVALID_FRONTMATTER: unclosed YAML frontmatter `---` delimiter".to_string(),
            );
            continue;
        }
        // Any file carrying CORTEX epistemic/sealing keys uses strict CORTEX lint + fail-closed
        // `H12` sensitivity (including tampered `local_only` and omitted-sensitivity files).
        if parsed.inspection.has_cortex_epistemic_or_sealing_keys {
            classify_cortex_keyed_in_vanilla(
                raw,
                &file.rel_path,
                &parsed,
                &lint_ctx,
                strictly_local,
                &mut part,
                findings,
            );
            continue;
        }
        let is_local_only = parsed.inspection.explicit_local_only;
        let sec_errs = check_raw_security_lines(raw, &file.rel_path);
        if !sec_errs.is_empty() {
            push_redacted_or_full_security_error(
                findings,
                strictly_local,
                is_local_only,
                &file.rel_path,
                parsed.uid.clone(),
                "SECURITY_VIOLATION",
                sec_errs.join("; "),
            );
        }
        if !strictly_local && is_local_only {
            part.local_only_skipped_adrs += 1;
            continue;
        }
        part.vanilla_adrs += 1;
        if parsed.status.is_retired() {
            part.superseded_or_deprecated_adrs += 1;
        }
        part.docs.push(parsed);
    }
    part
}

/// Evaluate vanilla Nygard/MADR drift and security checks with strictly zero DB/SCIP/host touches.
pub(crate) fn evaluate_adr_health_vanilla(
    ws_ctx: &WorkspaceContext,
    config: &AdrHealthConfig,
    strictly_local: bool,
) -> Result<AdrHealthReport, AdrHealthError> {
    let mut findings: Vec<AdrHealthFinding> = Vec::new();
    let part = classify_vanilla_raw_files(ws_ctx, config, strictly_local, &mut findings);

    let doc_refs: Vec<&VanillaParsedAdr> = part.docs.iter().collect();
    check_vanilla_duplicate_prefixes(&doc_refs, &mut findings);
    check_vanilla_status_drift(&doc_refs, &part.extra_known_targets, &mut findings);

    let tracked_index = TrackedFilesIndex::build(&ws_ctx.tracked_files);
    for doc in &part.docs {
        if doc.status.is_retired() {
            continue;
        }
        if doc.has_invalid_date {
            findings.push(AdrHealthFinding {
                code: CODE_ADR_VANILLA_INVALID_DATE.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: doc.uid.clone(),
                related_uid: None,
                path: Some(doc.rel_path.clone()),
                message: format!(
                    "invalid or placeholder ADR date `{}` (expected strict `YYYY-MM-DD` or RFC 3339)",
                    doc.raw_date.as_deref().unwrap_or("")
                ),
            });
        }
        check_vanilla_broken_links_for_doc(doc, ws_ctx, config.expected_euid, &mut findings);
        check_vanilla_citations_and_globs(
            doc,
            ws_ctx,
            &tracked_index,
            config.expected_euid,
            &mut findings,
        );
    }

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.uid.cmp(&b.uid))
            .then_with(|| a.message.cmp(&b.message))
    });
    let error_count = findings
        .iter()
        .filter(|f| f.severity == AdrHealthSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == AdrHealthSeverity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == AdrHealthSeverity::Info)
        .count();
    let ok = error_count == 0 && (!config.strict || warning_count == 0);

    Ok(AdrHealthReport {
        ok,
        strict: config.strict,
        summary: AdrHealthSummary {
            docs_adr_present: ws_ctx.docs_adr_present,
            total_files: ws_ctx.adr_files.len(),
            active_sealed_adrs: part.active_sealed_adrs,
            provisional_adrs: part.provisional_adrs,
            superseded_or_deprecated_adrs: part.superseded_or_deprecated_adrs,
            local_only_skipped_adrs: part.local_only_skipped_adrs,
            enforced_in_ci_adrs: 0,
            advisory_enforced_adrs: 0,
            error_count,
            warning_count,
            info_count,
            db_sync_status: DbSyncStatus::Absent,
            scip_status: ScipHealthStatus::Absent,
            git_log_truncated: false,
            shallow_repo: ws_ctx.shallow_repo,
            scip_detail: None,
            scip_timed_out: false,
            scip_timeout_cause: None,
            db_detail: None,
            vanilla_mode: true,
            vanilla_adrs: part.vanilla_adrs,
            resolved_adr_dir: ws_ctx.resolved_adr_dir.clone(),
        },
        findings,
        enforcement_badges: Vec::new(),
    })
}
