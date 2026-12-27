//! Confined 5-stage loader, validator, and single-pass distiller for `PROVISIONAL` ADR drafts
//! supplied via `cortex_steelman_challenge(draft_adr_path=...)` (`ADR-20261223-4A6AF8`).
//!
//! Enforces strict 3-segment `docs/adr/<leaf>.md` syntax, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`
//! opens with `fstat` (`is_file`, `uid == expected_euid`, `nlink == 1`, `<= 64 KiB`), post-open
//! intermediate-directory `(dev, ino)` TOCTOU checks, exact-case APFS/HFS+ canonical verification,
//! pre-lint uniform fail-closed `H12` sensitivity isolation under non-local egress, explicit
//! `PROVISIONAL`-only validation, one-way reversibility ratcheting, and indirect prompt-injection
//! isolation.

#![forbid(unsafe_code)]

use crate::adr_health::conflicts::find_unit_conflicts_between_bodies;
use crate::adr_health::is_strict_normative_decision_heading;
use crate::adr_registry::{
    AdrLintSeverity, MAX_ADR_FILE_BYTES, is_forbidden_bidi_or_zw_char, lint_adr_markdown,
};
use crate::bpe_budget::{
    BpeSampleCounter, extract_decision_clauses_with_heading, strip_node_metadata_headers,
    truncate_utf8_word_boundary_ellipsis,
};
use crate::fs_safe::verify_no_symlink_chain_full;
use crate::grants::{
    GrantTier, OperationKind, classify_raw_rel_segments_for_op, contains_confusable_path_homoglyph,
};
use crate::md_sync::parse_markdown_adr;
use crate::path_globs::extract_path_globs_from_text;
use crate::path_policy_glob::RepoPathPolicy;
use crate::rcu::ActiveSnapshot;
use crate::retrieval::{RecallNodeHit, normalize_retrieval_egress};
use crate::schema::{EdgeRelation, EpistemicStatus, NodeType, Reversibility, Sensitivity};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub const MAX_DRAFT_ADR_PATH_BYTES: usize = 512;
pub const MAX_DRAFT_ADR_DISTILL_TOKENS: usize = 320;
pub const MAX_DRAFT_HEADING_CHARS: usize = 120;
pub const MAX_DRAFT_UNIT_CLAUSES_PER_DOC: usize = 32;
pub const MAX_DRAFT_AUDIT_BLIND_SPOTS: usize = 4;
pub const MAX_DRAFT_AUDIT_BULLET_CHARS: usize = 160;
const MAX_DRAFT_LINK_TARGETS: usize = 4;
const MAX_DRAFT_LINT_WARNINGS: usize = 4;
const MAX_DRAFT_DEPENDS_ON_BFS_NODES: usize = 64;

const UNIFORM_NON_LOCAL_UNAVAILABLE_MSG: &str =
    "POLICY_EGRESS_DENIED: draft_adr_path is unavailable or not explicitly marked sensitivity: shareable or public under non-local egress";
const STATIC_TAMPER_MSG: &str =
    "POLICY_TAMPER_DETECTED: draft_adr_path failed confinement, symlink, hardlink, or ownership verification";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftAdrError {
    /// Maps to `INVALID_PARAMS` -> JSON-RPC `-32602`.
    InvalidParams(String),
    /// Maps to `ADR_LINT_FAILED` -> JSON-RPC `-32602`.
    LintFailed(String),
    /// Maps to `POLICY_EGRESS_DENIED` -> JSON-RPC `-32001`.
    EgressDenied(String),
    /// Maps to `POLICY_TAMPER_DETECTED` -> JSON-RPC `-32001`.
    PolicyTamper(String),
}

impl DraftAdrError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidParams(_) => "INVALID_PARAMS",
            Self::LintFailed(_) => "ADR_LINT_FAILED",
            Self::EgressDenied(_) => "POLICY_EGRESS_DENIED",
            Self::PolicyTamper(_) => "POLICY_TAMPER_DETECTED",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::InvalidParams(m)
            | Self::LintFailed(m)
            | Self::EgressDenied(m)
            | Self::PolicyTamper(m) => m.as_str(),
        }
    }

    pub fn into_prefixed_string(self) -> String {
        let code = self.code();
        let msg = match self {
            Self::InvalidParams(m)
            | Self::LintFailed(m)
            | Self::EgressDenied(m)
            | Self::PolicyTamper(m) => m,
        };
        if msg.starts_with(code) {
            msg
        } else {
            format!("{code}: {msg}")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDraftAdr {
    pub rel_path: String,
    pub uid: String,
    pub sanitized_heading: String,
    pub sensitivity: Sensitivity,
    pub declared_reversibility: Option<Reversibility>,
    pub path_globs: Vec<String>,
    pub exclude_path_globs: Vec<String>,
    pub amends: Vec<String>,
    pub supersedes: Vec<String>,
    pub depends_on: Vec<String>,
    pub assumptions: Vec<String>,
    pub revisit_if: Vec<String>,
    pub distilled_decision_text: String,
    pub raw_body_for_unit_check: String,
    pub lint_warning_hints: Vec<String>,
}

impl ValidatedDraftAdr {
    /// Enforce the one-way reversibility ratchet: a `one_way_door` draft always escalates
    /// effective reversibility to `OneWayDoor` even if the caller passed `two_way_door`.
    #[inline]
    pub fn effective_reversibility(&self, requested: Reversibility) -> Reversibility {
        if self.declared_reversibility == Some(Reversibility::OneWayDoor) {
            Reversibility::OneWayDoor
        } else {
            requested
        }
    }

    /// Untrusted single-line draft display tag (`[untrusted draft: UID — heading]`).
    pub fn untrusted_display_label(&self) -> String {
        if self.sanitized_heading.is_empty() {
            format!("[untrusted draft: {}]", self.uid)
        } else {
            format!("[untrusted draft: {} — {}]", self.uid, self.sanitized_heading)
        }
    }
}

/// Sanitize untrusted single-line text by stripping control characters, bidi/zero-width Unicode,
/// XML angle/ampersand characters, and markdown backticks/fences, collapsing whitespace, and
/// capping to `max_chars`.
pub fn sanitize_single_line_label(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut cleaned = String::with_capacity(raw.len().min(max_chars.saturating_mul(2)));
    let mut prev_space = true;
    for (idx, ch) in raw.char_indices() {
        if ch.is_control()
            || matches!(ch, '\u{00AD}' | '\u{FEFF}')
            || is_forbidden_bidi_or_zw_char(idx, ch)
            || matches!(
                ch as u32,
                0x2028..=0x2029 | 0xE0000..=0xE0FFF
            )
            || matches!(ch, '<' | '>' | '&' | '`')
        {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        cleaned.push(ch);
        prev_space = false;
    }
    let trimmed = cleaned.trim();
    truncate_utf8_word_boundary_ellipsis(trimmed, max_chars)
}

/// Stage 1: Validate strict 3-segment `docs/adr/<leaf>.md` syntax and workspace-relative
/// read-tier confinement.
pub fn validate_draft_adr_rel_path<'a>(
    raw: &'a str,
    repo_path_policy: &RepoPathPolicy,
) -> Result<&'a str, DraftAdrError> {
    if raw.is_empty() || raw.len() > MAX_DRAFT_ADR_PATH_BYTES {
        return Err(DraftAdrError::InvalidParams(
            "INVALID_PARAMS: draft_adr_path must be a non-empty path <= 512 bytes".to_string(),
        ));
    }
    if raw != raw.trim() {
        return Err(DraftAdrError::InvalidParams(
            "INVALID_PARAMS: draft_adr_path must not have leading or trailing whitespace"
                .to_string(),
        ));
    }
    if raw.contains('\0')
        || raw.chars().any(char::is_control)
        || raw
            .char_indices()
            .any(|(i, c)| is_forbidden_bidi_or_zw_char(i, c))
        || contains_confusable_path_homoglyph(raw)
    {
        return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()));
    }
    if raw.contains('\\') || raw.starts_with('/') {
        return Err(DraftAdrError::InvalidParams(
            "INVALID_PARAMS: draft_adr_path must be a workspace-relative `docs/adr/<leaf>.md` path"
                .to_string(),
        ));
    }
    let segs: Vec<&str> = raw.split('/').collect();
    if segs.contains(&"..") {
        return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()));
    }
    if segs.len() != 3 || segs[0] != "docs" || segs[1] != "adr" {
        return Err(DraftAdrError::InvalidParams(
            "INVALID_PARAMS: draft_adr_path must match exact 3-segment `docs/adr/<leaf>.md`"
                .to_string(),
        ));
    }
    let leaf = segs[2];
    if leaf.is_empty()
        || leaf == "."
        || leaf.starts_with('.')
        || !leaf.ends_with(".md")
        || leaf.len() <= 3
    {
        return Err(DraftAdrError::InvalidParams(
            "INVALID_PARAMS: draft_adr_path leaf must be a non-hidden `.md` filename".to_string(),
        ));
    }
    if classify_raw_rel_segments_for_op(raw, &[], repo_path_policy, OperationKind::Read)
        != GrantTier::NormalWorkspace
    {
        return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()));
    }
    Ok(leaf)
}

fn non_local_or_invalid(strictly_local: bool, local_msg: &str) -> DraftAdrError {
    if strictly_local {
        DraftAdrError::InvalidParams(format!("INVALID_PARAMS: {local_msg}"))
    } else {
        DraftAdrError::EgressDenied(UNIFORM_NON_LOCAL_UNAVAILABLE_MSG.to_string())
    }
}

fn check_real_dir_meta(
    path: &Path,
    expected_euid: u32,
    strictly_local: bool,
) -> Result<(u64, u64), DraftAdrError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(non_local_or_invalid(
                strictly_local,
                "draft_adr_path directory does not exist under docs/adr/",
            ));
        }
        Err(_) => return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string())),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != expected_euid {
        return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()));
    }
    Ok((meta.dev(), meta.ino()))
}

fn verify_dir_unchanged(
    path: &Path,
    expected: (u64, u64),
    expected_euid: u32,
) -> Result<(), DraftAdrError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()))?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != expected_euid
        || (meta.dev(), meta.ino()) != expected
    {
        return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()));
    }
    Ok(())
}

/// Stage 2: Open `docs/adr/<leaf>.md` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verify `fstat`
/// regular file + EUID + `nlink == 1` + `<= 64 KiB`, re-verify parent/leaf `(dev, ino)` TOCTOU,
/// verify exact case under `canon_ws_root`, and stream bounded valid UTF-8.
fn open_and_read_confined_draft(
    canon_ws_root: &Path,
    raw_rel: &str,
    leaf: &str,
    expected_euid: u32,
    strictly_local: bool,
) -> Result<String, DraftAdrError> {
    let docs_dir = canon_ws_root.join("docs");
    let adr_dir = docs_dir.join("adr");
    let docs_id = check_real_dir_meta(&docs_dir, expected_euid, strictly_local)?;
    let adr_dir_id = check_real_dir_meta(&adr_dir, expected_euid, strictly_local)?;

    let leaf_path = adr_dir.join(leaf);
    match fs::symlink_metadata(&leaf_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(non_local_or_invalid(
                strictly_local,
                "draft_adr_path not found under docs/adr/",
            ));
        }
        Err(_) => return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string())),
    }

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&leaf_path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(non_local_or_invalid(
                strictly_local,
                "draft_adr_path not found under docs/adr/",
            ));
        }
        Err(_) => return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string())),
    };

    let fd_meta = file
        .metadata()
        .map_err(|_| DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()))?;
    if !fd_meta.is_file() || fd_meta.uid() != expected_euid || fd_meta.nlink() != 1 {
        return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()));
    }
    if fd_meta.len() > MAX_ADR_FILE_BYTES as u64 {
        return Err(non_local_or_invalid(
            strictly_local,
            "draft_adr_path exceeds 64 KiB ADR size limit",
        ));
    }

    // Post-open intermediate-directory + leaf `(dev, ino)` TOCTOU verification and symlink check.
    verify_dir_unchanged(&docs_dir, docs_id, expected_euid)?;
    verify_dir_unchanged(&adr_dir, adr_dir_id, expected_euid)?;
    let leaf_recheck = fs::symlink_metadata(&leaf_path)
        .map_err(|_| DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()))?;
    if leaf_recheck.file_type().is_symlink()
        || !leaf_recheck.is_file()
        || leaf_recheck.uid() != expected_euid
        || (leaf_recheck.dev(), leaf_recheck.ino()) != (fd_meta.dev(), fd_meta.ino())
    {
        return Err(DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()));
    }
    verify_no_symlink_chain_full(&leaf_path)
        .map_err(|_| DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()))?;

    // Exact-case canonical containment check (defeats case-insensitive APFS/HFS+ smuggling).
    let canon_leaf = fs::canonicalize(&leaf_path)
        .map_err(|_| DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()))?;
    let rel_canon = canon_leaf
        .strip_prefix(canon_ws_root)
        .map_err(|_| DraftAdrError::PolicyTamper(STATIC_TAMPER_MSG.to_string()))?;
    if rel_canon != Path::new(raw_rel) {
        return Err(non_local_or_invalid(
            strictly_local,
            "draft_adr_path exact casing does not match on-disk file",
        ));
    }

    let mut bytes = Vec::with_capacity((fd_meta.len() as usize).min(MAX_ADR_FILE_BYTES) + 1);
    (&file)
        .take((MAX_ADR_FILE_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| non_local_or_invalid(strictly_local, "failed reading draft_adr_path"))?;
    if bytes.len() > MAX_ADR_FILE_BYTES {
        return Err(non_local_or_invalid(
            strictly_local,
            "draft_adr_path exceeds 64 KiB ADR size limit",
        ));
    }
    if bytes.contains(&0) {
        return Err(non_local_or_invalid(
            strictly_local,
            "draft_adr_path contains NUL bytes",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| non_local_or_invalid(strictly_local, "draft_adr_path is not valid UTF-8"))
}

fn static_lint_warning_hint(code: &str) -> &'static str {
    match code {
        "ADR_MISSING_RECOMMENDED_SECTION" => "missing recommended ADR section heading",
        "ADR_MULTI_PHASE_BLOAT" => "ADR body looks multi-phase; consider splitting single-axis scope",
        "ADR_STALE_PROVISIONAL_STATUS_PROSE" => {
            "remove prose Status line; track lifecycle in YAML frontmatter"
        }
        "ADR_BODY_SIZE_BLOAT" => {
            "PROVISIONAL ADR core body exceeds 8 KiB budget; tighten to architectural contract"
        }
        "ADR_DRAFT_CODE_BLOCK_BLOAT" => {
            "PROVISIONAL ADR contains heavy fenced code blocks; move code into plan/PR"
        }
        "ADR_DRAFT_FILE_INVENTORY_BLOAT" => {
            "PROVISIONAL ADR enumerates many source files; focus on boundary contracts"
        }
        "ADR_UMBRELLA_AMENDS_BLOAT" => {
            "ADR declares >= 5 amends targets; consider splitting unrelated axes"
        }
        "ADR_AMENDS_TABLE_MISMATCH" => {
            "relationship table lists prior ADRs omitted from YAML amends"
        }
        _ => "review ADR lint warning via `cortex adr lint docs/adr`",
    }
}

fn derive_draft_heading(title_opt: Option<&str>, body: &str, uid: &str) -> String {
    if let Some(t) = title_opt.map(str::trim).filter(|s| !s.is_empty()) {
        return sanitize_single_line_label(t, MAX_DRAFT_HEADING_CHARS);
    }
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(h) = trimmed.strip_prefix('#') {
            let clean = h.trim_start_matches('#').trim();
            if !clean.is_empty() {
                return sanitize_single_line_label(clean, MAX_DRAFT_HEADING_CHARS);
            }
        }
    }
    sanitize_single_line_label(uid, MAX_DRAFT_HEADING_CHARS)
}

fn distill_draft_decision_text(title: &str, body: &str, max_tokens: usize) -> String {
    let clauses = extract_decision_clauses_with_heading(body, is_strict_normative_decision_heading);
    let mut parts: Vec<String> = Vec::new();
    let mut counter = BpeSampleCounter::default();
    let title_clean = sanitize_single_line_label(title, MAX_DRAFT_HEADING_CHARS);
    if !title_clean.is_empty() {
        counter.push(&title_clean);
        parts.push(title_clean);
    }
    if !clauses.is_empty() {
        for clause in clauses {
            let clean = sanitize_single_line_label(&clause.text, 240);
            if clean.is_empty() {
                continue;
            }
            let mut next = counter;
            next.push(" ");
            next.push(&clean);
            if next.estimated_tokens() > max_tokens {
                break;
            }
            counter = next;
            parts.push(clean);
        }
    } else {
        let stripped = strip_node_metadata_headers(body);
        for line in stripped.lines() {
            let clean = sanitize_single_line_label(line, 240);
            if clean.is_empty() {
                continue;
            }
            let mut next = counter;
            next.push(" ");
            next.push(&clean);
            if next.estimated_tokens() > max_tokens {
                break;
            }
            counter = next;
            parts.push(clean);
        }
    }
    parts.join(" ")
}

/// Build the single-pass Steelman query combining `decision_summary` with the distilled draft
/// heading and normative `## Decision` clauses, strictly bounded to `<= 320` BPE tokens.
pub fn build_single_pass_steelman_query(
    decision_summary: &str,
    draft: &ValidatedDraftAdr,
) -> String {
    let mut out = decision_summary.trim().to_string();
    let mut counter = BpeSampleCounter::default();
    counter.push(&out);
    if counter.estimated_tokens() >= MAX_DRAFT_ADR_DISTILL_TOKENS
        || draft.distilled_decision_text.is_empty()
    {
        return out;
    }
    for word in draft.distilled_decision_text.split_whitespace() {
        let mut next = counter;
        if !out.is_empty() {
            next.push(" ");
        }
        next.push(word);
        if next.estimated_tokens() > MAX_DRAFT_ADR_DISTILL_TOKENS {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        counter = next;
    }
    out
}

/// Load, confine, validate, and distill a `PROVISIONAL` ADR draft under `canon_ws_root`.
pub fn load_and_validate_draft_adr(
    canon_ws_root: &Path,
    raw_rel_path: &str,
    effective_egress: &str,
    expected_euid: u32,
    repo_path_policy: &RepoPathPolicy,
) -> Result<ValidatedDraftAdr, DraftAdrError> {
    let egress = normalize_retrieval_egress(effective_egress);
    let strictly_local = egress == "strictly_local";

    // Stage 1: Strict 3-segment syntax and read-tier confinement.
    let leaf = validate_draft_adr_rel_path(raw_rel_path, repo_path_policy)?;

    // Stage 2: Hardened `O_NOFOLLOW | O_NONBLOCK` open, `fstat`, `(dev, ino)` TOCTOU & case check.
    let raw_text = open_and_read_confined_draft(
        canon_ws_root,
        raw_rel_path,
        leaf,
        expected_euid,
        strictly_local,
    )?;

    // Stage 3: Pre-lint uniform fail-closed `H12` sensitivity gate.
    let parsed = match parse_markdown_adr(&raw_text) {
        Ok(p) => p,
        Err(err) => {
            return Err(if strictly_local {
                DraftAdrError::InvalidParams(format!(
                    "INVALID_PARAMS: invalid draft ADR frontmatter: {err}"
                ))
            } else {
                DraftAdrError::EgressDenied(UNIFORM_NON_LOCAL_UNAVAILABLE_MSG.to_string())
            });
        }
    };
    let sensitivity = match parsed.frontmatter.sensitivity {
        Some(s @ (Sensitivity::Public | Sensitivity::Shareable)) => s,
        Some(Sensitivity::LocalOnly) | None if !strictly_local => {
            return Err(DraftAdrError::EgressDenied(
                UNIFORM_NON_LOCAL_UNAVAILABLE_MSG.to_string(),
            ));
        }
        Some(Sensitivity::LocalOnly) | None => Sensitivity::LocalOnly,
    };

    // Stage 4: Explicit `PROVISIONAL`-only validation, code-only static lint, reversibility ratchet.
    match parsed.frontmatter.epistemic_status {
        Some(EpistemicStatus::Provisional) => {}
        None => {
            return Err(DraftAdrError::InvalidParams(
                "INVALID_PARAMS: draft_adr_path requires explicit `epistemic_status: PROVISIONAL` in YAML frontmatter".to_string(),
            ));
        }
        Some(EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional) => {
            return Err(DraftAdrError::InvalidParams(
                "INVALID_PARAMS: draft_adr_path accepts PROVISIONAL drafts only; inspect sealed ADRs via recall_context or cortex adr health".to_string(),
            ));
        }
    }

    let lint_rep = lint_adr_markdown(&raw_text, raw_rel_path);
    let mut err_codes: Vec<String> = Vec::new();
    let mut warn_hints: Vec<String> = Vec::new();
    for f in &lint_rep.findings {
        match f.severity {
            AdrLintSeverity::Error => {
                let tag = match f.line {
                    Some(l) => format!("{}@L{l}", f.code),
                    None => f.code.clone(),
                };
                if !err_codes.contains(&tag) && err_codes.len() < 8 {
                    err_codes.push(tag);
                }
            }
            AdrLintSeverity::Warning => {
                if warn_hints.len() < MAX_DRAFT_LINT_WARNINGS {
                    let hint = format!("[{}] {}", f.code, static_lint_warning_hint(&f.code));
                    if !warn_hints.contains(&hint) {
                        warn_hints.push(hint);
                    }
                }
            }
        }
    }
    if !err_codes.is_empty() {
        return Err(DraftAdrError::LintFailed(format!(
            "ADR_LINT_FAILED: [{}]",
            err_codes.join(", ")
        )));
    }

    let fm = parsed.frontmatter;
    let uid = lint_rep
        .uid
        .as_deref()
        .map(|u| sanitize_single_line_label(u, 64))
        .filter(|u| !u.is_empty())
        .ok_or_else(|| {
            DraftAdrError::LintFailed("ADR_LINT_FAILED: [INVALID_ADR_UID@L1]".to_string())
        })?;
    let sanitized_heading = derive_draft_heading(fm.title.as_deref(), &parsed.body, &uid);
    let path_globs = if !fm.path_globs.is_empty() {
        fm.path_globs
    } else {
        parsed
            .raw_frontmatter_yaml
            .as_deref()
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let sanitize_list = |items: Vec<String>, max_items: usize, max_chars: usize| -> Vec<String> {
        items
            .into_iter()
            .filter_map(|s| {
                let c = sanitize_single_line_label(&s, max_chars);
                (!c.is_empty()).then_some(c)
            })
            .take(max_items)
            .collect()
    };
    let amends = sanitize_list(fm.amends, MAX_DRAFT_LINK_TARGETS, 64);
    let supersedes = sanitize_list(fm.supersedes, MAX_DRAFT_LINK_TARGETS, 64);
    let depends_on = sanitize_list(fm.depends_on, MAX_DRAFT_LINK_TARGETS, 64);
    let assumptions = sanitize_list(fm.assumptions, 2, 120);
    let revisit_if = sanitize_list(fm.revisit_if, 2, 120);
    let distilled_decision_text =
        distill_draft_decision_text(&sanitized_heading, &parsed.body, MAX_DRAFT_ADR_DISTILL_TOKENS);

    Ok(ValidatedDraftAdr {
        rel_path: raw_rel_path.to_string(),
        uid,
        sanitized_heading,
        sensitivity,
        declared_reversibility: fm.reversibility,
        path_globs,
        exclude_path_globs: fm.exclude_path_globs,
        amends,
        supersedes,
        depends_on,
        assumptions,
        revisit_if,
        distilled_decision_text,
        raw_body_for_unit_check: parsed.body,
        lint_warning_hints: warn_hints,
    })
}

fn find_live_node_ci(
    snap: &ActiveSnapshot,
    namespace: &str,
    target_uid: &str,
    egress: &str,
) -> Option<crate::rcu::IndexedNode> {
    let node = snap
        .get_live_node_in_namespace(namespace, target_uid)
        .or_else(|| {
            if target_uid.bytes().any(|b| b.is_ascii_lowercase()) {
                snap.get_live_node_in_namespace(namespace, &target_uid.to_ascii_uppercase())
            } else {
                None
            }
        })?;
    node.sensitivity.is_allowed_for_egress(egress).then_some(node)
}

/// Bounded `H12`-filtered BFS over live outbound `EdgeRelation::DependsOn` edges in `snap`
/// detecting whether adding `draft_uid -> start_uid` would close a cycle for a restamp draft.
fn depends_on_reaches_draft_h12(
    snap: &ActiveSnapshot,
    namespace: &str,
    start_uid: &str,
    draft_uid: &str,
    egress: &str,
) -> bool {
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    visited.insert(start_uid.to_ascii_uppercase());
    queue.push_back(start_uid.to_string());

    while let Some(curr) = queue.pop_front() {
        let Some(edges) = snap.adj_out.get(&curr) else {
            continue;
        };
        for edge in edges {
            if edge.namespace != namespace || edge.relation != EdgeRelation::DependsOn {
                continue;
            }
            if edge.dst_uid.eq_ignore_ascii_case(draft_uid) {
                return true;
            }
            let Some(next) = snap.get_live_node_in_namespace(namespace, &edge.dst_uid) else {
                continue;
            };
            if !next.is_live_recallable() || !next.sensitivity.is_allowed_for_egress(egress) {
                continue;
            }
            let key = next.uid.to_ascii_uppercase();
            if visited.len() < MAX_DRAFT_DEPENDS_ON_BFS_NODES && visited.insert(key) {
                queue.push_back(next.uid);
            }
        }
    }
    false
}

/// Resolve Stage-5 declared `amends:`, `supersedes:`, and `depends_on:` targets against `snap`,
/// emitting concrete link defects ahead of resolved target reminders (`ADR-20261227-EB62D3`).
fn resolve_draft_link_targets(
    draft: &ValidatedDraftAdr,
    snap: &ActiveSnapshot,
    namespace: &str,
    egress: &str,
    push_capped: &mut impl FnMut(String),
) {
    let mut defects: Vec<String> = Vec::new();
    let mut resolved: Vec<String> = Vec::new();
    let draft_live_in_snap = find_live_node_ci(snap, namespace, &draft.uid, egress).is_some();

    for (rel_label, list) in [("amends", &draft.amends), ("supersedes", &draft.supersedes)] {
        for target_uid in list.iter().take(MAX_DRAFT_LINK_TARGETS) {
            match find_live_node_ci(snap, namespace, target_uid, egress) {
                Some(node) => {
                    let safe_title = sanitize_single_line_label(&node.title, 72);
                    resolved.push(format!(
                        "[Draft Audit: Target] `{}` declares `{rel_label}: {}` ({safe_title}) — verify compatibility of unchanged clauses.",
                        draft.uid, node.uid
                    ));
                }
                None => {
                    defects.push(format!(
                        "[Draft Audit: Target] `{}` declares `{rel_label}: {target_uid}` which is not found in active recallable scope.",
                        draft.uid
                    ));
                }
            }
        }
    }

    for target_uid in draft.depends_on.iter().take(MAX_DRAFT_LINK_TARGETS) {
        match find_live_node_ci(snap, namespace, target_uid, egress) {
            None => {
                defects.push(format!(
                    "[Draft Audit: Target] `{}` declares `depends_on: {target_uid}` which is not found in active recallable scope.",
                    draft.uid
                ));
            }
            Some(node) if !matches!(node.node_type, NodeType::Decision | NodeType::Axiom) => {
                defects.push(format!(
                    "[Draft Audit: Target] `{}` declares `depends_on: {}` which is not an active Decision or Axiom target.",
                    draft.uid, node.uid
                ));
            }
            Some(node)
                if crate::exocortex_rejected_options::has_visible_active_superseder(
                    snap, namespace, &node.uid, egress,
                ) =>
            {
                defects.push(format!(
                    "[Draft Audit: Target] `{}` declares `depends_on: {}` which is superseded in active scope — depend on its replacement.",
                    draft.uid, node.uid
                ));
            }
            Some(node)
                if draft_live_in_snap
                    && depends_on_reaches_draft_h12(snap, namespace, &node.uid, &draft.uid, egress) =>
            {
                defects.push(format!(
                    "[Draft Audit: Target] `{}` declares `depends_on: {}` which forms a dependency cycle in active scope.",
                    draft.uid, node.uid
                ));
            }
            Some(node) => {
                let safe_title = sanitize_single_line_label(&node.title, 72);
                resolved.push(format!(
                    "[Draft Audit: Target] `{}` declares `depends_on: {}` ({safe_title}) — verify compatibility with prerequisite invariants.",
                    draft.uid, node.uid
                ));
            }
        }
    }

    for msg in defects.into_iter().chain(resolved) {
        push_capped(msg);
    }
}

/// Evaluate Stage 5 draft audit blind spots (declared `amends`/`supersedes`/`depends_on` target
/// resolution, bounded deterministic `unit_params_conflict` checks against matched active ADRs
/// excluding declared `amends`/`supersedes` targets, and static lint warnings).
///
/// Returns `(draft_audit_blind_spots, has_unit_conflict)`.
pub fn evaluate_draft_audit_blind_spots(
    draft: &ValidatedDraftAdr,
    snap_opt: Option<&ActiveSnapshot>,
    namespace: &str,
    effective_egress: &str,
    active_hits: &[&RecallNodeHit],
) -> (Vec<String>, bool) {
    evaluate_draft_audit_blind_spots_with_tracked_files(
        draft,
        snap_opt,
        namespace,
        effective_egress,
        active_hits,
        None,
    )
}

/// Evaluate Stage 5 draft audit blind spots including optional workspace tracked-file fanout
/// analysis (emitting at most one sanitized `[Draft Audit: Scope]` bullet strictly after unit
/// conflict and link-target alerts).
pub fn evaluate_draft_audit_blind_spots_with_tracked_files(
    draft: &ValidatedDraftAdr,
    snap_opt: Option<&ActiveSnapshot>,
    namespace: &str,
    effective_egress: &str,
    active_hits: &[&RecallNodeHit],
    tracked_files_opt: Option<&[String]>,
) -> (Vec<String>, bool) {
    let egress = normalize_retrieval_egress(effective_egress);
    let mut bullets: Vec<String> = Vec::new();
    let mut has_unit_conflict = false;
    let mut push_capped = |raw: String| {
        if bullets.len() < MAX_DRAFT_AUDIT_BLIND_SPOTS {
            let text = truncate_utf8_word_boundary_ellipsis(&raw, MAX_DRAFT_AUDIT_BULLET_CHARS);
            if !bullets.contains(&text) {
                bullets.push(text);
            }
        }
    };

    // 1. Bounded `unit_params_conflict` against matched active ADRs (skipping declared
    //    `amends:` / `supersedes:` targets per `ADR-20261222-BD73E9`; `depends_on:` stays eligible).
    for hit in active_hits.iter().take(4) {
        let declared_link = draft
            .amends
            .iter()
            .chain(draft.supersedes.iter())
            .any(|u| u.eq_ignore_ascii_case(&hit.uid));
        if declared_link || hit.uid.eq_ignore_ascii_case(&draft.uid) {
            continue;
        }
        let peer_body = snap_opt
            .and_then(|s| s.get_live_node_in_namespace(namespace, &hit.uid))
            .map(|n| n.body)
            .unwrap_or_else(|| hit.body.clone());
        for (dim, detail) in find_unit_conflicts_between_bodies(
            &draft.raw_body_for_unit_check,
            &peer_body,
            MAX_DRAFT_UNIT_CLAUSES_PER_DOC,
        ) {
            has_unit_conflict = true;
            push_capped(format!(
                "[Draft Audit: Unit Conflict] `{}` conflicts with active [{}] on `{dim}` ({detail}); align parameter or declare amends/supersedes.",
                draft.uid, hit.uid
            ));
        }
    }

    // 2. Declared `amends:` / `supersedes:` / `depends_on:` target resolution (live snapshot only).
    if let Some(snap) = snap_opt {
        resolve_draft_link_targets(draft, snap, namespace, egress, &mut push_capped);
    }

    // 3. Optional broad `path_globs` fanout check (capped to 1 sanitized bullet, strictly after
    //    higher-priority unit-conflict and target-resolution alerts).
    if let Some(tracked_files) = tracked_files_opt
        && let Some(msg) = crate::adr_health::glob_hygiene::format_draft_scope_blind_spot(
            &draft.uid,
            &draft.path_globs,
            &draft.exclude_path_globs,
            tracked_files,
            |raw| sanitize_single_line_label(raw, 40),
        )
    {
        push_capped(msg);
    }

    // 4. Static ADR lint hygiene warnings (never raw draft prose).
    for hint in &draft.lint_warning_hints {
        push_capped(format!("[Draft Audit: Lint] {hint}"));
    }

    (bullets, has_unit_conflict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn tmp_ws(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "cx-steelman-draft-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("docs/adr")).unwrap();
        fs::canonicalize(&p).unwrap()
    }

    #[test]
    fn stage1_through_stage4_confinement_h12_hardlink_symlink_ratchet_and_lint() {
        let ws = tmp_ws("matrix");
        let euid = fs::metadata(&ws).unwrap().uid();
        let policy = RepoPathPolicy::empty();

        // Stage 1 rejections.
        for bad in [
            "",
            "../docs/adr/a.md",
            "docs/adr/../secret.md",
            "docs/adr/sub/a.md",
            "docs/adr/.env.md",
            "docs/adr/a.txt",
            "Docs/adr/a.md",
            "docs/adr/a.MD",
            " docs/adr/a.md",
            "_cortex/decisions/ADR-1.md",
            "/etc/passwd",
        ] {
            assert!(
                load_and_validate_draft_adr(&ws, bad, "cloud_llm", euid, &policy).is_err(),
                "must reject `{bad}`"
            );
        }

        // Uniform non-local error across absent, omitted sensitivity, local_only, and bad YAML.
        let omitted_rel = "docs/adr/ADR-20261223-AA0001-omitted.md";
        fs::write(
            ws.join(omitted_rel),
            "---\nuid: ADR-20261223-AA0001\ntitle: \"Omitted\"\nepistemic_status: PROVISIONAL\n---\n# Omitted\nSECRET_CANARY_OMITTED\n",
        )
        .unwrap();
        let local_rel = "docs/adr/ADR-20261223-AA0002-local.md";
        fs::write(
            ws.join(local_rel),
            "---\nuid: ADR-20261223-AA0002\ntitle: \"Local\"\nepistemic_status: PROVISIONAL\nsensitivity: local_only\n---\n# Local\nSECRET_CANARY_LOCAL\n",
        )
        .unwrap();
        let bad_yaml_rel = "docs/adr/ADR-20261223-AA0003-badyaml.md";
        fs::write(
            ws.join(bad_yaml_rel),
            "---\nuid: ADR-20261223-AA0003\nSECRET_CANARY_KEY: 1\nSECRET_CANARY_KEY: 2\n---\n",
        )
        .unwrap();

        let err_missing =
            load_and_validate_draft_adr(&ws, "docs/adr/ADR-NOPE.md", "cloud_llm", euid, &policy)
                .unwrap_err();
        let err_omitted =
            load_and_validate_draft_adr(&ws, omitted_rel, "cloud_llm", euid, &policy).unwrap_err();
        let err_local =
            load_and_validate_draft_adr(&ws, local_rel, "cloud_llm", euid, &policy).unwrap_err();
        let err_yaml =
            load_and_validate_draft_adr(&ws, bad_yaml_rel, "cloud_llm", euid, &policy).unwrap_err();
        assert_eq!(err_missing, err_omitted);
        assert_eq!(err_omitted, err_local);
        assert_eq!(err_local, err_yaml);
        assert_eq!(err_local.code(), "POLICY_EGRESS_DENIED");
        assert!(!err_local.message().contains("SECRET_CANARY"));
        assert!(!err_local.message().contains("AA0002"));

        // Strictly local accepts local_only PROVISIONAL draft cleanly.
        let ok_local =
            load_and_validate_draft_adr(&ws, local_rel, "strictly_local", euid, &policy)
                .expect("strictly_local allows local_only draft");
        assert_eq!(ok_local.sensitivity, Sensitivity::LocalOnly);

        // Symlink and hardlink rejected as PolicyTamper.
        let outside = ws.join("outside.md");
        fs::write(
            &outside,
            "---\nuid: ADR-20261223-BB0001\ntitle: \"Out\"\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n# Out\n",
        )
        .unwrap();
        let sym_rel = "docs/adr/ADR-20261223-BB0001-sym.md";
        symlink(&outside, ws.join(sym_rel)).unwrap();
        assert_eq!(
            load_and_validate_draft_adr(&ws, sym_rel, "cloud_llm", euid, &policy)
                .unwrap_err()
                .code(),
            "POLICY_TAMPER_DETECTED"
        );
        let hl_rel = "docs/adr/ADR-20261223-BB0001-hl.md";
        fs::hard_link(&outside, ws.join(hl_rel)).unwrap();
        assert_eq!(
            load_and_validate_draft_adr(&ws, hl_rel, "cloud_llm", euid, &policy)
                .unwrap_err()
                .code(),
            "POLICY_TAMPER_DETECTED"
        );

        // Forged HUMAN_VERIFIED rejected with InvalidParams.
        let sealed_rel = "docs/adr/ADR-20261223-CC0001-sealed.md";
        fs::write(
            ws.join(sealed_rel),
            "---\nuid: ADR-20261223-CC0001\ntitle: \"Sealed\"\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\n---\n# Sealed\n",
        )
        .unwrap();
        assert_eq!(
            load_and_validate_draft_adr(&ws, sealed_rel, "cloud_llm", euid, &policy)
                .unwrap_err()
                .code(),
            "INVALID_PARAMS"
        );

        // Valid shareable PROVISIONAL one_way_door draft ratchets reversibility upward.
        let good_rel = "docs/adr/ADR-20261223-DD0001-good.md";
        fs::write(
            ws.join(good_rel),
            "---\nuid: ADR-20261223-DD0001\ntitle: \"Timeout Budget\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\npath_globs:\n  - \"src/net/**\"\n---\n\n# Timeout Budget\n\n## Decision\n\nRPC requests must enforce a 250ms deadline.\n",
        )
        .unwrap();
        let draft = load_and_validate_draft_adr(&ws, good_rel, "cloud_llm", euid, &policy)
            .expect("valid shareable draft");
        assert_eq!(
            draft.effective_reversibility(Reversibility::TwoWayDoor),
            Reversibility::OneWayDoor
        );
        assert_eq!(draft.uid, "ADR-20261223-DD0001");
        assert!(draft.untrusted_display_label().starts_with("[untrusted draft:"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn draft_audit_scope_sanitizes_untrusted_globs_and_respects_priority_order() {
        let tracked: Vec<String> = (0..100).map(|i| format!("src/mod_{i:02}.rs")).collect();
        let draft = ValidatedDraftAdr {
            rel_path: "docs/adr/ADR-20261223-EE0001-scope.md".to_string(),
            uid: "ADR-20261223-EE0001".to_string(),
            sanitized_heading: "Broad Scope".to_string(),
            sensitivity: Sensitivity::Shareable,
            declared_reversibility: Some(Reversibility::OneWayDoor),
            path_globs: vec!["src/**".to_string(), "src/<script>".to_string()],
            exclude_path_globs: Vec::new(),
            amends: Vec::new(),
            supersedes: Vec::new(),
            depends_on: Vec::new(),
            assumptions: Vec::new(),
            revisit_if: Vec::new(),
            distilled_decision_text: String::new(),
            raw_body_for_unit_check: "## Decision\n\nTimeout is 500ms.\n".to_string(),
            lint_warning_hints: vec![
                "[ADR_BODY_SIZE_BLOAT] PROVISIONAL ADR core body exceeds 8 KiB budget; tighten to architectural contract"
                    .to_string(),
            ],
        };
        let (bullets, has_conflict) = evaluate_draft_audit_blind_spots_with_tracked_files(
            &draft,
            None,
            "ws:test",
            "cloud_llm",
            &[],
            Some(&tracked),
        );
        assert!(!has_conflict);
        assert!(
            bullets.iter().any(|b| b.starts_with("[Draft Audit: Scope]")),
            "expected scope bullet: {bullets:?}"
        );
        assert!(
            bullets.iter().any(|b| b.contains("ADR_BODY_SIZE_BLOAT")),
            "expected static lint hint: {bullets:?}"
        );

        // Exclude carving brings fanout below threshold -> 0 Scope bullets.
        let mut carved = draft.clone();
        carved.exclude_path_globs = vec!["src/mod_{1,2,3,4,5,6,7,8,9}*.rs".to_string()];
        let (carved_bullets, _) = evaluate_draft_audit_blind_spots_with_tracked_files(
            &carved,
            None,
            "ws:test",
            "cloud_llm",
            &[],
            Some(&tracked),
        );
        assert!(
            !carved_bullets
                .iter()
                .any(|b| b.starts_with("[Draft Audit: Scope]")),
            "exclude_path_globs carving must clear scope bullet: {carved_bullets:?}"
        );

        // Untrusted glob carrying XML/bidi chars is sanitized before emission.
        let mut nasty = draft.clone();
        nasty.path_globs = vec!["src/\u{202E}*".to_string()];
        let tracked_bidi: Vec<String> = (0..100)
            .map(|i| format!("src/\u{202E}f{i:02}.rs"))
            .collect();
        let (nasty_bullets, _) = evaluate_draft_audit_blind_spots_with_tracked_files(
            &nasty,
            None,
            "ws:test",
            "cloud_llm",
            &[],
            Some(&tracked_bidi),
        );
        let scope_b = nasty_bullets
            .iter()
            .find(|b| b.starts_with("[Draft Audit: Scope]"))
            .expect("expected scope bullet");
        assert!(!scope_b.contains('\u{202E}'), "bidi char leaked: {scope_b}");
        assert!(
            scope_b.chars().count() <= MAX_DRAFT_AUDIT_BULLET_CHARS
                && scope_b.contains("exclude_path_globs"),
            "scope bullet must fit within 160 chars with remediation intact: {scope_b}"
        );

        // Priority ordering at MAX_DRAFT_AUDIT_BLIND_SPOTS = 4:
        // Unit Conflict > Target Resolution > Scope > Lint.
        let peer_a = RecallNodeHit {
            uid: "ADR-20260101-AAA001".to_string(),
            namespace: "ws:test".to_string(),
            node_type: crate::schema::NodeType::Decision,
            title: "Timeout A".to_string(),
            body: "## Decision\n\nRPC request timeout must be 100ms.\n".to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            sensitivity: Sensitivity::Public,
            rrf_score: 1.0,
            valid_from: "2026-01-01".to_string(),
            wal_seq: 1,
            review_horizon_days: 180,
            review_due: false,
            last_reviewed_at: None,
            contest_status: None,
            omitted_clauses: 0,
            total_clauses: 1,
            matched_bullet_flags: Vec::new(),
            bullet_source_indices: Vec::new(),
            bullet_uncondensed_flags: Vec::new(),
            stage1_incomplete: false,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
        };
        let mut peer_b = peer_a.clone();
        peer_b.uid = "ADR-20260101-BBB002".to_string();
        peer_b.body = "## Decision\n\nRPC request timeout must be 900ms.\n".to_string();

        let snap = ActiveSnapshot::empty("test");
        let mut prio_draft = draft.clone();
        prio_draft.raw_body_for_unit_check =
            "## Decision\n\nRPC request timeout must be 500ms.\n".to_string();
        prio_draft.amends = vec!["ADR-20260101-CCC003".to_string()];
        prio_draft.lint_warning_hints = vec![
            "[ADR_BODY_SIZE_BLOAT] hint 1".to_string(),
            "[ADR_UMBRELLA_AMENDS_BLOAT] hint 2".to_string(),
        ];
        // 2 Unit Conflicts + 1 Target + 1 Scope = 4 (evicting both Lint hints).
        let (prio_4, has_u) = evaluate_draft_audit_blind_spots_with_tracked_files(
            &prio_draft,
            Some(&snap),
            "ws:test",
            "cloud_llm",
            &[&peer_a, &peer_b],
            Some(&tracked),
        );
        assert!(has_u);
        assert_eq!(prio_4.len(), MAX_DRAFT_AUDIT_BLIND_SPOTS);
        assert!(prio_4[0].starts_with("[Draft Audit: Unit Conflict]"));
        assert!(prio_4[1].starts_with("[Draft Audit: Unit Conflict]"));
        assert!(prio_4[2].starts_with("[Draft Audit: Target]"));
        assert!(prio_4[3].starts_with("[Draft Audit: Scope]"));

        // 2 Unit Conflicts + 2 Targets = 4 -> Scope must NOT crowd out Target or Unit Conflict.
        prio_draft.amends.push("ADR-20260101-DDD004".to_string());
        let (prio_full, _) = evaluate_draft_audit_blind_spots_with_tracked_files(
            &prio_draft,
            Some(&snap),
            "ws:test",
            "cloud_llm",
            &[&peer_a, &peer_b],
            Some(&tracked),
        );
        assert_eq!(prio_full.len(), MAX_DRAFT_AUDIT_BLIND_SPOTS);
        assert!(
            !prio_full
                .iter()
                .any(|b| b.starts_with("[Draft Audit: Scope]")),
            "Scope must never crowd out Unit Conflict or Target alerts: {prio_full:?}"
        );
    }

    #[test]
    fn stage5_depends_on_parity_h12_zero_oracle_supersedes_cycle_bfs_and_unit_conflict() {
        use crate::rcu::{IndexedNode, RcuIndex};
        use crate::schema::{EdgeRecord, NodeRecord, NodeType, StageStatus};

        let rcu = RcuIndex::new("det");
        let ns = "ws:stage5-dep";
        let vec = vec![0.0f32; 384];
        let mk_node = |rowid: i64, uid: &str, nt: NodeType, title: &str, sens: Sensitivity| {
            IndexedNode::from_record(&NodeRecord {
                rowid_id: rowid,
                uid: uid.to_string(),
                namespace: ns.to_string(),
                node_type: nt,
                title: title.to_string(),
                body: "## Decision\n\nRPC request timeout must be 200ms.\n".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: sens,
                model_id: "det".to_string(),
                rev_seq: 1,
                wal_seq: rowid,
                valid_from: "2026-12-01T00:00:00Z".to_string(),
                valid_until: None,
                origin_trace_id: None,
                review_horizon_days: 180,
                change_reason: None,
                created_at: "2026-12-01T00:00:00Z".to_string(),
                updated_at: "2026-12-01T00:00:00Z".to_string(),
            })
        };

        rcu.upsert_node(None, mk_node(1, "ADR-PREREQ", NodeType::Decision, "Prereq ADR", Sensitivity::Public), vec.clone(), "2026-12-01T00:00:00Z").unwrap();
        rcu.upsert_node(None, mk_node(2, "ADR-LOCAL-DEP", NodeType::Decision, "Secret Dep", Sensitivity::LocalOnly), vec.clone(), "2026-12-01T00:00:00Z").unwrap();
        rcu.upsert_node(None, mk_node(3, "RULE-BAD-TYPE", NodeType::Rule, "Standing Rule", Sensitivity::Public), vec.clone(), "2026-12-01T00:00:00Z").unwrap();
        rcu.upsert_node(None, mk_node(4, "ADR-ZOMBIE", NodeType::Decision, "Old Superseded", Sensitivity::Public), vec.clone(), "2026-12-01T00:00:00Z").unwrap();
        rcu.upsert_node(None, mk_node(5, "ADR-NEW-PUB", NodeType::Decision, "Public Replacement", Sensitivity::Public), vec.clone(), "2026-12-01T00:00:00Z").unwrap();
        rcu.upsert_node(None, mk_node(6, "ADR-RESTAMP", NodeType::Decision, "Existing Restamp", Sensitivity::Public), vec.clone(), "2026-12-01T00:00:00Z").unwrap();
        rcu.upsert_node(None, mk_node(7, "ADR-CYCLE-B", NodeType::Decision, "Cycle Peer B", Sensitivity::Public), vec.clone(), "2026-12-01T00:00:00Z").unwrap();
        rcu.upsert_node(None, mk_node(8, "ADR-CYCLE-MID-LOC", NodeType::Decision, "Hidden Mid", Sensitivity::LocalOnly), vec.clone(), "2026-12-01T00:00:00Z").unwrap();
        rcu.upsert_node(None, mk_node(9, "ADR-CYCLE-C", NodeType::Decision, "Cycle Via Local", Sensitivity::Public), vec, "2026-12-01T00:00:00Z").unwrap();

        let mk_edge = |id: &str, src: &str, dst: &str, rel: EdgeRelation, seq: i64| EdgeRecord {
            edge_id: id.to_string(),
            namespace: ns.to_string(),
            src_uid: src.to_string(),
            dst_uid: dst.to_string(),
            relation: rel,
            weight: 1.0,
            stage_status: StageStatus::Active,
            rev_seq: 1,
            wal_seq: seq,
            valid_from: "2026-12-01T00:00:00Z".to_string(),
            valid_until: None,
            change_reason: None,
            updated_at: "2026-12-01T00:00:00Z".to_string(),
        };
        rcu.apply_edge_mutations(&[
            mk_edge("E-SUP", "ADR-NEW-PUB", "ADR-ZOMBIE", EdgeRelation::Supersedes, 20),
            mk_edge("E-CYC-PUB", "ADR-CYCLE-B", "ADR-RESTAMP", EdgeRelation::DependsOn, 21),
            mk_edge("E-CYC-L1", "ADR-CYCLE-C", "ADR-CYCLE-MID-LOC", EdgeRelation::DependsOn, 22),
            mk_edge("E-CYC-L2", "ADR-CYCLE-MID-LOC", "ADR-RESTAMP", EdgeRelation::DependsOn, 23),
        ]);
        let snap = rcu.load_snapshot();

        // 1. Missing vs LocalOnly produce identical neutral cloud_llm messages (zero H12 oracle).
        let mk_draft = |uid: &str, deps: Vec<&str>, amends: Vec<&str>| ValidatedDraftAdr {
            rel_path: format!("docs/adr/{uid}.md"),
            uid: uid.to_string(),
            sanitized_heading: "Draft".to_string(),
            sensitivity: Sensitivity::Shareable,
            declared_reversibility: Some(Reversibility::OneWayDoor),
            path_globs: Vec::new(),
            exclude_path_globs: Vec::new(),
            amends: amends.into_iter().map(str::to_string).collect(),
            supersedes: Vec::new(),
            depends_on: deps.into_iter().map(str::to_string).collect(),
            assumptions: Vec::new(),
            revisit_if: Vec::new(),
            distilled_decision_text: String::new(),
            raw_body_for_unit_check: "## Decision\n\nRPC request timeout must be 900ms.\n".to_string(),
            lint_warning_hints: Vec::new(),
        };

        let (b_missing, _) = evaluate_draft_audit_blind_spots(&mk_draft("ADR-NEW-1", vec!["ADR-MISSING"], vec![]), Some(&snap), ns, "cloud_llm", &[]);
        let (b_local, _) = evaluate_draft_audit_blind_spots(&mk_draft("ADR-NEW-1", vec!["ADR-LOCAL-DEP"], vec![]), Some(&snap), ns, "cloud_llm", &[]);
        assert_eq!(
            b_missing[0].replace("ADR-MISSING", "X"),
            b_local[0].replace("ADR-LOCAL-DEP", "X"),
            "missing and local_only depends_on targets must emit identical cloud_llm message"
        );
        // strictly_local resolves ADR-LOCAL-DEP cleanly.
        let (b_local_ok, _) = evaluate_draft_audit_blind_spots(&mk_draft("ADR-NEW-1", vec!["ADR-LOCAL-DEP"], vec![]), Some(&snap), ns, "strictly_local", &[]);
        assert!(b_local_ok[0].contains("Secret Dep"), "{b_local_ok:?}");

        // 2. Non-Decision/Axiom (`RULE-BAD-TYPE`) and superseded (`ADR-ZOMBIE`) are flagged as defects
        //    AHEAD of valid resolved `amends:` reminders (defect-first ordering!).
        let defect_draft = mk_draft(
            "ADR-NEW-2",
            vec!["RULE-BAD-TYPE", "ADR-ZOMBIE"],
            vec!["ADR-PREREQ", "ADR-NEW-PUB"],
        );
        let (b_def, _) = evaluate_draft_audit_blind_spots(&defect_draft, Some(&snap), ns, "cloud_llm", &[]);
        assert_eq!(b_def.len(), 4, "{b_def:?}");
        assert!(b_def[0].contains("not an active Decision or Axiom"), "{b_def:?}");
        assert!(b_def[1].contains("superseded in active scope"), "{b_def:?}");
        assert!(b_def[2].contains("amends: ADR-PREREQ"), "{b_def:?}");

        // 3. Restamp draft detects visible public DependsOn cycle, while a cycle passing through
        //    a LocalOnly intermediate node does NOT leak under cloud_llm (zero H12 cycle oracle),
        //    and IS detected under strictly_local!
        let (b_cyc_pub, _) = evaluate_draft_audit_blind_spots(&mk_draft("ADR-RESTAMP", vec!["ADR-CYCLE-B"], vec![]), Some(&snap), ns, "cloud_llm", &[]);
        assert!(b_cyc_pub[0].contains("dependency cycle"), "{b_cyc_pub:?}");

        let (b_cyc_loc_cloud, _) = evaluate_draft_audit_blind_spots(&mk_draft("ADR-RESTAMP", vec!["ADR-CYCLE-C"], vec![]), Some(&snap), ns, "cloud_llm", &[]);
        assert!(!b_cyc_loc_cloud[0].contains("dependency cycle"), "cloud_llm must not traverse LocalOnly mid node: {b_cyc_loc_cloud:?}");

        let (b_cyc_loc_local, _) = evaluate_draft_audit_blind_spots(&mk_draft("ADR-RESTAMP", vec!["ADR-CYCLE-C"], vec![]), Some(&snap), ns, "strictly_local", &[]);
        assert!(b_cyc_loc_local[0].contains("dependency cycle"), "strictly_local detects cycle via LocalOnly mid: {b_cyc_loc_local:?}");

        // 4. `depends_on:` targets stay eligible for `unit_params_conflict` (unlike `amends:`).
        let prereq_hit = RecallNodeHit {
            uid: "ADR-PREREQ".to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: "Prereq ADR".to_string(),
            body: "## Decision\n\nRPC request timeout must be 200ms.\n".to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            sensitivity: Sensitivity::Public,
            rrf_score: 1.0,
            valid_from: "2026-12-01".to_string(),
            wal_seq: 1,
            review_horizon_days: 180,
            review_due: false,
            last_reviewed_at: None,
            contest_status: None,
            omitted_clauses: 0,
            total_clauses: 1,
            matched_bullet_flags: Vec::new(),
            bullet_source_indices: Vec::new(),
            bullet_uncondensed_flags: Vec::new(),
            stage1_incomplete: false,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
        };
        let (b_unit, has_unit) = evaluate_draft_audit_blind_spots(
            &mk_draft("ADR-NEW-3", vec!["ADR-PREREQ"], vec![]),
            Some(&snap),
            ns,
            "cloud_llm",
            &[&prereq_hit],
        );
        assert!(has_unit, "depends_on target must still trigger unit_params_conflict: {b_unit:?}");
        assert!(b_unit[0].starts_with("[Draft Audit: Unit Conflict]"), "{b_unit:?}");

        // 5. Offline (`snap_opt: None`) skips `depends_on:` target resolution cleanly.
        let (b_off, _) = evaluate_draft_audit_blind_spots(&mk_draft("ADR-NEW-4", vec!["ADR-MISSING"], vec![]), None, ns, "cloud_llm", &[]);
        assert!(b_off.is_empty(), "offline must skip target resolution: {b_off:?}");

        // 6. Soft hyphen `\u{00AD}` stripped by `sanitize_single_line_label`.
        assert!(!sanitize_single_line_label("soft\u{00AD}hyphen", 64).contains('\u{00AD}'));
    }
}
