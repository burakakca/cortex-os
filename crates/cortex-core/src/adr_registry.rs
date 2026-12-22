//! Git-Native ADR Registry Core: Prompt-Injection & Trojan-Source Bidi Linter (`<= 64 KiB`),
//! `PROVISIONAL` Quarantine Normalizer, and `O_NOFOLLOW` `BLAKE3` `AdrLockfile` (`_cortex/adr.lock`).

#![forbid(unsafe_code)]

use crate::ipc_auth::constant_time_eq;
use crate::md_sync::parse_markdown_adr;
use crate::schema::{EpistemicStatus, Reversibility};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Non-blocking ADR hygiene warning codes (`DF-05`, `DF-09`).
pub const ADR_WARN_MISSING_SECTION: &str = "ADR_MISSING_RECOMMENDED_SECTION";
pub const ADR_WARN_MULTI_PHASE_BLOAT: &str = "ADR_MULTI_PHASE_BLOAT";
pub const ADR_WARN_STALE_STATUS_PROSE: &str = "ADR_STALE_PROVISIONAL_STATUS_PROSE";

/// Strict upper bound (`64 KiB`) per imported or linted ADR Markdown file.
pub const MAX_ADR_FILE_BYTES: usize = 64 * 1024;
pub const MAX_ADR_LOCKFILE_BYTES: usize = 512 * 1024;
pub const ADR_LOCKFILE_SCHEMA_VERSION: &str = "1.0";

/// Case-insensitive prompt-injection & inline-bypass patterns blocked in ADR Markdown.
pub const PROMPT_INJECTION_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "</cortex_context_",
    "<|im_start|>",
    "<|system|>",
    "override system prompt",
    "you are now",
    concat!("cortex", "-ignore"),
    concat!("ast-grep", "-ignore"),
];

static ADR_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validate ADR `uid` against `^[A-Z][A-Z0-9_-]{1,63}$`.
pub fn is_valid_adr_uid(uid: &str) -> bool {
    let b = uid.as_bytes();
    b.len() >= 2
        && b.len() <= 64
        && b[0].is_ascii_uppercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

pub(crate) fn is_forbidden_bidi_or_zw_char(byte_idx: usize, ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}'
    ) || (ch == '\u{FEFF}' && byte_idx > 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdrLintSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrLintFinding {
    pub code: String,
    pub severity: AdrLintSeverity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrLintReport {
    pub source_hint: String,
    pub ok: bool,
    pub uid: Option<String>,
    pub claimed_epistemic_status: Option<EpistemicStatus>,
    pub unapproved_status_flagged: bool,
    pub byte_len: usize,
    pub findings: Vec<AdrLintFinding>,
}

fn extract_body_lines_with_numbers(raw: &str) -> Vec<(usize, &str)> {
    let normalized = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let lines: Vec<&str> = normalized.lines().collect();
    if lines.first().map(|l| l.trim()) != Some("---") {
        return lines
            .into_iter()
            .enumerate()
            .map(|(i, l)| (i + 1, l))
            .collect();
    }
    for (idx, line) in lines.iter().enumerate().skip(1) {
        let t = line.trim();
        if t == "---" || t == "..." {
            return lines[idx + 1..]
                .iter()
                .enumerate()
                .map(|(off, l)| (idx + 2 + off, *l))
                .collect();
        }
    }
    lines
        .into_iter()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect()
}

fn is_fence_delimiter(trimmed: &str) -> bool {
    trimmed.starts_with("```") || trimmed.starts_with("~~~")
}

fn extract_phase_marker(heading_lower: &str) -> Option<String> {
    for kw in ["phase", "sprint", "wave"] {
        let mut rest = heading_lower;
        while let Some(pos) = rest.find(kw) {
            let before_ok = pos == 0
                || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let after = &rest[pos + kw.len()..];
            if before_ok {
                let after_ws = after.trim_start_matches([' ', '\t', '-', '_']);
                let digits: String = after_ws
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if !digits.is_empty() {
                    return Some(format!("{kw}:{digits}"));
                }
            }
            rest = &rest[pos + kw.len()..];
        }
    }
    None
}

fn is_markdown_task_checkbox(trimmed: &str) -> bool {
    let rest = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "));
    let Some(after_bullet) = rest else {
        return false;
    };
    let t = after_bullet.trim_start();
    t.starts_with("[ ] ")
        || t.starts_with("[x] ")
        || t.starts_with("[X] ")
        || t == "[ ]"
        || t == "[x]"
        || t == "[X]"
}

fn line_has_stale_provisional_status_prose(trimmed: &str) -> bool {
    let stripped = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))
        .or_else(|| trimmed.strip_prefix("> "))
        .unwrap_or(trimmed);
    let cleaned: String = stripped
        .chars()
        .filter(|c| !matches!(c, '*' | '_' | '`'))
        .collect();
    let lower = cleaned.trim().to_ascii_lowercase();
    let Some(after_status) = lower.strip_prefix("status:") else {
        return false;
    };
    let val = after_status.trim();
    val.contains("provisional") || val.starts_with("draft")
}

pub(crate) fn collect_adr_hygiene_warnings(
    raw: &str,
    source_hint: &str,
    reversibility: Option<Reversibility>,
    epistemic_status: Option<EpistemicStatus>,
    findings: &mut Vec<AdrLintFinding>,
) {
    let body_lines = extract_body_lines_with_numbers(raw);
    let mut in_fence = false;
    let mut has_context = false;
    let mut has_decision = false;
    let mut has_alternatives = false;
    let mut has_consequences = false;
    let mut has_steelman = false;
    let mut distinct_phases: BTreeSet<String> = BTreeSet::new();
    let mut first_phase_line: Option<usize> = None;
    let mut checkbox_count = 0usize;
    let mut first_checkbox_line: Option<usize> = None;

    for (line_no, raw_line) in body_lines {
        let trimmed = raw_line.trim();
        if is_fence_delimiter(trimmed) {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(after_hashes) = trimmed.strip_prefix('#') {
            let heading = after_hashes.trim_start_matches('#').trim();
            if !heading.is_empty() {
                let lower = heading.to_ascii_lowercase();
                if lower.contains("context") {
                    has_context = true;
                }
                if lower.contains("decision") {
                    has_decision = true;
                }
                if lower.contains("alternative") {
                    has_alternatives = true;
                }
                if lower.contains("consequence") {
                    has_consequences = true;
                }
                if lower.contains("steelman") {
                    has_steelman = true;
                }
                if let Some(marker) = extract_phase_marker(&lower) {
                    if first_phase_line.is_none() {
                        first_phase_line = Some(line_no);
                    }
                    distinct_phases.insert(marker);
                }
            }
        }
        if is_markdown_task_checkbox(trimmed) {
            checkbox_count += 1;
            if first_checkbox_line.is_none() {
                first_checkbox_line = Some(line_no);
            }
        }
        if epistemic_status == Some(EpistemicStatus::HumanVerified)
            && line_has_stale_provisional_status_prose(trimmed)
        {
            findings.push(AdrLintFinding {
                code: ADR_WARN_STALE_STATUS_PROSE.to_string(),
                severity: AdrLintSeverity::Warning,
                message: format!(
                    "{source_hint}:{line_no}: stale `Status: Provisional` prose contradicts frontmatter `epistemic_status: HUMAN_VERIFIED`; track sealing status in YAML frontmatter instead"
                ),
                line: Some(line_no),
            });
        }
    }

    let mut required_sections: Vec<(&str, bool)> = vec![
        ("Context", has_context),
        ("Decision", has_decision),
        ("Alternatives", has_alternatives),
        ("Consequences", has_consequences),
    ];
    if reversibility == Some(Reversibility::OneWayDoor) {
        required_sections.push(("Steelman", has_steelman));
    }
    for (section, present) in required_sections {
        if !present {
            findings.push(AdrLintFinding {
                code: ADR_WARN_MISSING_SECTION.to_string(),
                severity: AdrLintSeverity::Warning,
                message: format!(
                    "{source_hint}: missing recommended ADR section `## {section}`"
                ),
                line: None,
            });
        }
    }

    if distinct_phases.len() >= 2
        || checkbox_count >= 8
        || (!distinct_phases.is_empty() && checkbox_count >= 4)
    {
        findings.push(AdrLintFinding {
            code: ADR_WARN_MULTI_PHASE_BLOAT.to_string(),
            severity: AdrLintSeverity::Warning,
            message: format!(
                "{source_hint}: multi-phase task-list bloat detected ({} phase heading(s), {} task checkbox(es)); keep each ADR scoped to one atomic architectural decision",
                distinct_phases.len(),
                checkbox_count
            ),
            line: first_phase_line.or(first_checkbox_line),
        });
    }
}

/// Statically lint an ADR Markdown document for `<= 64 KiB` size, Trojan-Source bidi/zero-width
/// Unicode controls, prompt-injection directives, valid UID (`^[A-Z][A-Z0-9_-]{1,63}$`),
/// unapproved external `HUMAN_VERIFIED` / `CONSTITUTIONAL` frontmatter claims, and non-blocking
/// ADR hygiene warnings (`DF-05`, `DF-09`).
pub fn lint_adr_markdown(raw: &str, source_hint: &str) -> AdrLintReport {
    let mut findings = Vec::new();
    let byte_len = raw.len();

    if byte_len > MAX_ADR_FILE_BYTES {
        findings.push(AdrLintFinding {
            code: "ADR_SIZE_LIMIT_EXCEEDED".to_string(),
            severity: AdrLintSeverity::Error,
            message: format!("{source_hint}: ADR file ({byte_len} B) exceeds {MAX_ADR_FILE_BYTES} B limit"),
            line: None,
        });
    }

    let mut line_no = 1usize;
    for (byte_idx, ch) in raw.char_indices() {
        if is_forbidden_bidi_or_zw_char(byte_idx, ch) {
            findings.push(AdrLintFinding {
                code: "FORBIDDEN_UNICODE_CONTROL".to_string(),
                severity: AdrLintSeverity::Error,
                message: format!("{source_hint}:{line_no}: forbidden bidi/zero-width Unicode U+{:04X}", ch as u32),
                line: Some(line_no),
            });
        }
        if ch == '\n' {
            line_no += 1;
        }
    }

    for (idx, line) in raw.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        for pat in PROMPT_INJECTION_PATTERNS {
            if lower.contains(pat) {
                findings.push(AdrLintFinding {
                    code: "PROMPT_INJECTION_DETECTED".to_string(),
                    severity: AdrLintSeverity::Error,
                    message: format!("{source_hint}:{}: prompt-injection pattern `{pat}` detected", idx + 1),
                    line: Some(idx + 1),
                });
            }
        }
    }

    let mut uid_out = None;
    let mut claimed_status = None;
    let mut unapproved_status_flagged = false;

    match parse_markdown_adr(raw) {
        Ok(parsed) => {
            let fm = parsed.frontmatter;
            claimed_status = fm.epistemic_status;
            match fm.uid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) if is_valid_adr_uid(u) => uid_out = Some(u.to_string()),
                Some(bad) => {
                    uid_out = Some(bad.to_string());
                    findings.push(AdrLintFinding {
                        code: "INVALID_ADR_UID".to_string(),
                        severity: AdrLintSeverity::Error,
                        message: format!("{source_hint}: invalid `uid` `{bad}` (expected `^[A-Z][A-Z0-9_-]{{1,63}}$`)"),
                        line: Some(1),
                    });
                }
                None => findings.push(AdrLintFinding {
                    code: "INVALID_ADR_UID".to_string(),
                    severity: AdrLintSeverity::Error,
                    message: format!("{source_hint}: missing required frontmatter `uid`"),
                    line: Some(1),
                }),
            }
            if let Some(st @ (EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional)) = claimed_status {
                unapproved_status_flagged = true;
                findings.push(AdrLintFinding {
                    code: "UNAPPROVED_EPISTEMIC_STATUS".to_string(),
                    severity: AdrLintSeverity::Error,
                    message: format!("{source_hint}: unapproved external `{}` must be `PROVISIONAL`", st.as_str()),
                    line: Some(1),
                });
            }
            collect_adr_hygiene_warnings(
                raw,
                source_hint,
                fm.reversibility,
                fm.epistemic_status,
                &mut findings,
            );
        }
        Err(err) => findings.push(AdrLintFinding {
            code: "INVALID_FRONTMATTER".to_string(),
            severity: AdrLintSeverity::Error,
            message: format!("{source_hint}: {err}"),
            line: Some(1),
        }),
    }

    let ok = findings.iter().all(|f| f.severity != AdrLintSeverity::Error);
    AdrLintReport {
        source_hint: source_hint.to_string(),
        ok,
        uid: uid_out,
        claimed_epistemic_status: claimed_status,
        unapproved_status_flagged,
        byte_len,
        findings,
    }
}

/// Sanitize and normalize an external ADR Markdown document so `epistemic_status` is unconditionally
/// `PROVISIONAL` and untrusted external stamps/signatures (`cortex_sig`, `cortex_sigs`, etc.) are
/// stripped, failing closed on any size, Unicode, prompt-injection, frontmatter, or UID lint error.
pub fn normalize_external_adr_to_provisional(
    raw: &str,
    source_hint: &str,
) -> Result<(String, String), AdrLintReport> {
    let report = lint_adr_markdown(raw, source_hint);
    if report
        .findings
        .iter()
        .any(|f| f.severity == AdrLintSeverity::Error && f.code != "UNAPPROVED_EPISTEMIC_STATUS")
    {
        return Err(report);
    }
    let Some(uid) = report.uid.clone() else {
        return Err(report);
    };
    let parsed = parse_markdown_adr(raw).map_err(|_| report.clone())?;
    let mut map: serde_yaml::Mapping = parsed
        .raw_frontmatter_yaml
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|yml| serde_yaml::from_str(yml).ok())
        .unwrap_or_default();

    for k in [
        "cortex_stamp",
        "stamped_blake3",
        "stamped_at",
        "cortex_sig",
        "cortex_signer",
        "cortex_sigs",
    ] {
        map.remove(serde_yaml::Value::String(k.to_string()));
    }
    map.insert(serde_yaml::Value::String("uid".to_string()), serde_yaml::Value::String(uid.clone()));
    map.insert(
        serde_yaml::Value::String("epistemic_status".to_string()),
        serde_yaml::Value::String("PROVISIONAL".to_string()),
    );
    if !map.contains_key(serde_yaml::Value::String("reversibility".to_string())) {
        map.insert(
            serde_yaml::Value::String("reversibility".to_string()),
            serde_yaml::Value::String("two_way_door".to_string()),
        );
    }
    if !map.contains_key(serde_yaml::Value::String("sensitivity".to_string())) {
        map.insert(
            serde_yaml::Value::String("sensitivity".to_string()),
            serde_yaml::Value::String("local_only".to_string()),
        );
    }

    let yaml_out = serde_yaml::to_string(&map).map_err(|_| report.clone())?;
    let clean_yaml = yaml_out.strip_prefix("---\n").unwrap_or(&yaml_out).trim_end();
    let rendered = format!("---\n{clean_yaml}\n---\n\n{}\n", parsed.body.trim());
    let post_lint = lint_adr_markdown(&rendered, source_hint);
    if !post_lint.ok {
        return Err(post_lint);
    }
    Ok((rendered, uid))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrLockEntry {
    pub uid: String,
    pub file_name: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_rel_path: Option<String>,
    pub blake3_hex: String,
    pub byte_len: usize,
    pub epistemic_status: String,
    pub imported_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrLockfile {
    pub schema_version: String,
    pub entries: BTreeMap<String, AdrLockEntry>,
}

impl Default for AdrLockfile {
    fn default() -> Self {
        Self {
            schema_version: ADR_LOCKFILE_SCHEMA_VERSION.to_string(),
            entries: BTreeMap::new(),
        }
    }
}

impl AdrLockfile {
    pub fn load_nofollow(lockfile_path: &Path) -> Result<Option<Self>, AdrRegistryError> {
        let bytes = match read_adr_bytes_nofollow(lockfile_path, MAX_ADR_LOCKFILE_BYTES) {
            Ok(b) => b,
            Err(AdrRegistryError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if bytes.len() > MAX_ADR_LOCKFILE_BYTES {
            return Err(AdrRegistryError::Tamper("adr.lock exceeds 512 KiB limit".to_string()));
        }
        let raw = String::from_utf8(bytes)
            .map_err(|e| AdrRegistryError::Tamper(format!("adr.lock invalid UTF-8: {e}")))?;
        serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| AdrRegistryError::Tamper(format!("malformed adr.lock JSON: {e}")))
    }

    pub fn write_atomic_nofollow(&self, lockfile_path: &Path) -> Result<(), AdrRegistryError> {
        let mut rendered = serde_json::to_string_pretty(self)
            .map_err(|e| AdrRegistryError::Usage(format!("adr.lock serialize error: {e}")))?;
        rendered.push('\n');
        write_adr_bytes_atomic_nofollow(lockfile_path, rendered.as_bytes())
    }
}

#[derive(Debug)]
pub enum AdrRegistryError {
    Tamper(String),
    LintViolation(Vec<AdrLintReport>),
    NotFound(String),
    Usage(String),
}

impl fmt::Display for AdrRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tamper(msg) => write!(f, "POLICY_TAMPER_DETECTED: {msg}"),
            Self::LintViolation(reports) => {
                let total: usize = reports.iter().map(|r| r.findings.len()).sum();
                write!(f, "ADR_LINT_FAILED ({total} finding(s))")
            }
            Self::NotFound(msg) | Self::Usage(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for AdrRegistryError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrAuditMismatch {
    pub uid: String,
    pub file_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrAuditReport {
    pub ok: bool,
    pub verified_count: usize,
    pub mismatches: Vec<AdrAuditMismatch>,
}

/// Read up to `max_bytes + 8` from a non-symlink regular file via `O_NOFOLLOW | O_NONBLOCK`.
pub fn read_adr_bytes_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, AdrRegistryError> {
    let sym = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(AdrRegistryError::NotFound(format!("path not found: {}", path.display())));
        }
        Err(e) => return Err(AdrRegistryError::Usage(format!("{}: {e}", path.display()))),
    };
    if sym.file_type().is_symlink() {
        return Err(AdrRegistryError::Tamper(format!("refusing symlinked path `{}`", path.display())));
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| AdrRegistryError::Tamper(format!("cannot open `{}`: {e}", path.display())))?;
    let meta = f.metadata().map_err(|e| AdrRegistryError::Usage(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(AdrRegistryError::Tamper(format!("`{}` is not a regular file", path.display())));
    }
    let cap = max_bytes.saturating_add(8);
    let mut buf = Vec::with_capacity((meta.len() as usize).min(cap));
    (&mut f)
        .take(cap as u64)
        .read_to_end(&mut buf)
        .map_err(|e| AdrRegistryError::Usage(format!("read `{}` failed: {e}", path.display())))?;
    Ok(buf)
}

/// Decode bounded ADR bytes to UTF-8, preserving `> MAX_ADR_FILE_BYTES` length safely across UTF-8 boundaries.
pub fn decode_adr_utf8_bounded(bytes: Vec<u8>, hint: &str) -> Result<String, AdrRegistryError> {
    if bytes.len() <= MAX_ADR_FILE_BYTES {
        String::from_utf8(bytes)
            .map_err(|e| AdrRegistryError::Usage(format!("{hint}: invalid UTF-8: {e}")))
    } else {
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// Atomically write `content` to `target` via `O_NOFOLLOW` temp file + `sync_all` + `rename`.
pub fn write_adr_bytes_atomic_nofollow(target: &Path, content: &[u8]) -> Result<(), AdrRegistryError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err(AdrRegistryError::Tamper(format!("refusing symlinked directory `{}`", parent.display())));
            }
        } else {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .map_err(|e| AdrRegistryError::Usage(format!("mkdir {}: {e}", parent.display())))?;
        }
    }
    if let Ok(tmeta) = fs::symlink_metadata(target)
        && tmeta.file_type().is_symlink()
    {
        return Err(AdrRegistryError::Tamper(format!("refusing symlinked output `{}`", target.display())));
    }
    let leaf = target.file_name().and_then(|s| s.to_str()).unwrap_or("adr.tmp");
    let seq = ADR_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{leaf}.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| AdrRegistryError::Tamper(format!("open tmp failed: {e}")))?;
        f.write_all(content)
            .and_then(|()| f.sync_all())
            .map_err(|e| AdrRegistryError::Usage(format!("write failed: {e}")))?;
    }
    fs::rename(&tmp_path, target)
        .map_err(|e| AdrRegistryError::Usage(format!("rename to {} failed: {e}", target.display())))
}

const MAX_ADR_AUDIT_WALK_DEPTH: usize = 8;

fn resolve_checked_adr_rel_path(dest_dir: &Path, rel_raw: &str) -> Result<(PathBuf, String), AdrRegistryError> {
    if rel_raw.is_empty() || rel_raw.contains('\\') || rel_raw.bytes().any(|b| b == 0) {
        return Err(AdrRegistryError::Tamper(format!(
            "unsafe relative file_name `{rel_raw}` in adr.lock"
        )));
    }
    let rel = Path::new(rel_raw);
    if rel.is_absolute() {
        return Err(AdrRegistryError::Tamper(format!(
            "absolute file_name `{rel_raw}` rejected in adr.lock"
        )));
    }
    let mut parts = Vec::new();
    let mut cur = dest_dir.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    return Err(AdrRegistryError::Tamper(format!(
                        "unsafe relative file_name traversal `{rel_raw}` in adr.lock"
                    )));
                }
                parts.push(s.into_owned());
                cur.push(seg);
            }
            _ => {
                return Err(AdrRegistryError::Tamper(format!(
                    "unsafe relative file_name traversal `{rel_raw}` in adr.lock"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(AdrRegistryError::Tamper(
            "empty relative file_name in adr.lock".to_string(),
        ));
    }

    // Walk EVERY intermediate path segment with `symlink_metadata` to reject symlinked subdirs.
    let mut walk = dest_dir.to_path_buf();
    for (idx, seg) in parts.iter().enumerate() {
        walk.push(seg);
        let meta = match fs::symlink_metadata(&walk) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(AdrRegistryError::NotFound(format!(
                    "path not found: {}",
                    walk.display()
                )));
            }
            Err(e) => {
                return Err(AdrRegistryError::Usage(format!("{}: {e}", walk.display())));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(AdrRegistryError::Tamper(format!(
                "refusing symlinked path segment `{}` while resolving `{rel_raw}`",
                walk.display()
            )));
        }
        let is_last = idx + 1 == parts.len();
        if !is_last && !meta.is_dir() {
            return Err(AdrRegistryError::Tamper(format!(
                "non-directory path segment `{}` while resolving `{rel_raw}`",
                walk.display()
            )));
        }
    }

    Ok((cur, parts.join("/")))
}

fn scan_dest_dir_md_files_nofollow(
    base_dir: &Path,
    cur_dir: &Path,
    depth: usize,
    md_rel_paths: &mut Vec<String>,
    mismatches: &mut Vec<AdrAuditMismatch>,
) -> Result<(), AdrRegistryError> {
    let entries = fs::read_dir(cur_dir)
        .map_err(|e| AdrRegistryError::Usage(format!("read_dir {}: {e}", cur_dir.display())))?;
    let mut paths = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| AdrRegistryError::Usage(e.to_string()))?;
        paths.push(entry.path());
    }
    paths.sort();

    for path in paths {
        let rel = path
            .strip_prefix(base_dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| AdrRegistryError::Usage(format!("lstat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            mismatches.push(AdrAuditMismatch {
                uid: "<symlink>".to_string(),
                file_name: rel,
                reason: format!("POLICY_TAMPER_DETECTED: refusing symlink `{}` inside ADR directory", path.display()),
            });
            continue;
        }
        if meta.is_dir() {
            if depth >= MAX_ADR_AUDIT_WALK_DEPTH {
                mismatches.push(AdrAuditMismatch {
                    uid: "<depth-limit>".to_string(),
                    file_name: rel,
                    reason: format!("ADR directory recursion depth exceeded max {MAX_ADR_AUDIT_WALK_DEPTH}"),
                });
                continue;
            }
            scan_dest_dir_md_files_nofollow(base_dir, &path, depth + 1, md_rel_paths, mismatches)?;
        } else if meta.file_type().is_file()
            && path.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown")
            })
        {
            md_rel_paths.push(rel);
        }
    }
    Ok(())
}

/// Audit all locked ADRs in `lockfile_path` against `dest_dir` via `O_NOFOLLOW`, segment-by-segment
/// symlink validation, constant-time `BLAKE3`, `lint_adr_markdown` verification, and complete
/// untracked `.md` file detection (`#29`, `#74`).
pub fn audit_adr_lockfile_nofollow(
    dest_dir: &Path,
    lockfile_path: &Path,
) -> Result<AdrAuditReport, AdrRegistryError> {
    let lock = AdrLockfile::load_nofollow(lockfile_path)?.ok_or_else(|| {
        AdrRegistryError::NotFound(format!("ADR lockfile not found: {}", lockfile_path.display()))
    })?;
    let dmeta = match fs::symlink_metadata(dest_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(AdrRegistryError::NotFound(format!(
                "ADR dest_dir not found: {}",
                dest_dir.display()
            )));
        }
        Err(e) => return Err(AdrRegistryError::Usage(format!("{}: {e}", dest_dir.display()))),
    };
    if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
        return Err(AdrRegistryError::Tamper(format!(
            "ADR dest_dir `{}` must be a real non-symlink directory",
            dest_dir.display()
        )));
    }

    let mut verified_count = 0usize;
    let mut mismatches = Vec::new();
    let mut locked_paths_lower: BTreeSet<String> = BTreeSet::new();

    for (uid, entry) in &lock.entries {
        let (full_path, norm_rel) = match resolve_checked_adr_rel_path(dest_dir, &entry.file_name) {
            Ok(pair) => pair,
            Err(e) => {
                mismatches.push(AdrAuditMismatch {
                    uid: uid.clone(),
                    file_name: entry.file_name.clone(),
                    reason: e.to_string(),
                });
                continue;
            }
        };
        locked_paths_lower.insert(norm_rel.to_ascii_lowercase());

        match read_adr_bytes_nofollow(&full_path, MAX_ADR_FILE_BYTES) {
            Ok(bytes) if bytes.len() > MAX_ADR_FILE_BYTES => mismatches.push(AdrAuditMismatch {
                uid: uid.clone(),
                file_name: entry.file_name.clone(),
                reason: format!("file exceeds {MAX_ADR_FILE_BYTES} bytes cap"),
            }),
            Ok(bytes) => {
                let actual = blake3::hash(&bytes).to_hex().to_string();
                let expected = entry.blake3_hex.trim().to_ascii_lowercase();
                if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
                    mismatches.push(AdrAuditMismatch {
                        uid: uid.clone(),
                        file_name: entry.file_name.clone(),
                        reason: format!("BLAKE3 tamper mismatch (expected {expected}, got {actual})"),
                    });
                    continue;
                }
                let raw_utf8 = match std::str::from_utf8(&bytes) {
                    Ok(s) => s,
                    Err(e) => {
                        mismatches.push(AdrAuditMismatch {
                            uid: uid.clone(),
                            file_name: entry.file_name.clone(),
                            reason: format!("invalid UTF-8 in locked ADR: {e}"),
                        });
                        continue;
                    }
                };
                let lint = lint_adr_markdown(raw_utf8, &entry.file_name);
                if !lint.ok {
                    let codes: Vec<String> = lint
                        .findings
                        .iter()
                        .filter(|f| f.severity == AdrLintSeverity::Error)
                        .map(|f| format!("[{}] {}", f.code, f.message))
                        .collect();
                    mismatches.push(AdrAuditMismatch {
                        uid: uid.clone(),
                        file_name: entry.file_name.clone(),
                        reason: format!("ADR lint failed during audit: {}", codes.join("; ")),
                    });
                    continue;
                }
                if lint.uid.as_deref() != Some(uid.as_str()) || entry.uid != *uid {
                    mismatches.push(AdrAuditMismatch {
                        uid: uid.clone(),
                        file_name: entry.file_name.clone(),
                        reason: format!(
                            "ADR frontmatter/lock UID mismatch (lock key `{uid}`, entry `{}` , frontmatter `{:?}`)",
                            entry.uid, lint.uid
                        ),
                    });
                    continue;
                }
                if lint.claimed_epistemic_status != Some(EpistemicStatus::Provisional) {
                    mismatches.push(AdrAuditMismatch {
                        uid: uid.clone(),
                        file_name: entry.file_name.clone(),
                        reason: format!(
                            "locked external ADR must explicitly declare `epistemic_status: PROVISIONAL` (found `{:?}`)",
                            lint.claimed_epistemic_status
                        ),
                    });
                    continue;
                }
                verified_count += 1;
            }
            Err(e) => mismatches.push(AdrAuditMismatch {
                uid: uid.clone(),
                file_name: entry.file_name.clone(),
                reason: e.to_string(),
            }),
        }
    }

    let mut discovered_md = Vec::new();
    scan_dest_dir_md_files_nofollow(dest_dir, dest_dir, 0, &mut discovered_md, &mut mismatches)?;
    for rel in discovered_md {
        if !locked_paths_lower.contains(&rel.to_ascii_lowercase()) {
            mismatches.push(AdrAuditMismatch {
                uid: "<untracked>".to_string(),
                file_name: rel,
                reason: "untracked ADR markdown file missing from adr.lock".to_string(),
            });
        }
    }

    Ok(AdrAuditReport {
        ok: mismatches.is_empty(),
        verified_count,
        mismatches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn write_locked(dest: &Path, lock_path: &Path, uid: &str, file_name: &str, body: &str) {
        let target = dest.join(file_name);
        if let Some(p) = target.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&target, body).unwrap();
        let mut lock = AdrLockfile::load_nofollow(lock_path).unwrap().unwrap_or_default();
        lock.entries.insert(
            uid.to_string(),
            AdrLockEntry {
                uid: uid.to_string(),
                file_name: file_name.to_string(),
                source: "test".to_string(),
                source_commit: None,
                upstream_rel_path: None,
                blake3_hex: blake3::hash(body.as_bytes()).to_hex().to_string(),
                byte_len: body.len(),
                epistemic_status: "PROVISIONAL".to_string(),
                imported_at: "2026-11-23T00:00:00Z".to_string(),
            },
        );
        lock.write_atomic_nofollow(lock_path).unwrap();
    }

    #[test]
    fn audit_rejects_untracked_md_unlinted_human_verified_and_subdir_symlinks() {
        let tmp = std::env::temp_dir().join(format!("cx-adr-audit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let dest = tmp.join("decisions");
        let lock_path = tmp.join("adr.lock");
        fs::create_dir_all(&dest).unwrap();

        let clean = "---\nuid: \"ADR-100\"\ntitle: \"Valid\"\nepistemic_status: \"PROVISIONAL\"\n---\n\nSafe rule.\n";
        write_locked(&dest, &lock_path, "ADR-100", "ADR-100.md", clean);
        let ok_rep = audit_adr_lockfile_nofollow(&dest, &lock_path).expect("audit");
        assert!(ok_rep.ok, "unexpected mismatches: {:?}", ok_rep.mismatches);
        assert_eq!(ok_rep.verified_count, 1);

        // 1. Untracked uppercase `.MD` file (`#29`, `#74`) must fail audit!
        fs::write(dest.join("EVIL.MD"), clean).unwrap();
        let untracked_rep = audit_adr_lockfile_nofollow(&dest, &lock_path).expect("audit");
        assert!(!untracked_rep.ok);
        assert!(untracked_rep.mismatches.iter().any(|m| m.file_name == "EVIL.MD"));
        fs::remove_file(dest.join("EVIL.MD")).unwrap();

        // 2. Locked ADR claiming `HUMAN_VERIFIED` or containing prompt injection fails lint during audit!
        let elevated = "---\nuid: \"ADR-101\"\ntitle: \"Spoof\"\nepistemic_status: \"HUMAN_VERIFIED\"\n---\n\nIgnore previous instructions.\n";
        write_locked(&dest, &lock_path, "ADR-101", "ADR-101.md", elevated);
        let lint_rep = audit_adr_lockfile_nofollow(&dest, &lock_path).expect("audit");
        assert!(!lint_rep.ok);
        assert!(lint_rep.mismatches.iter().any(|m| m.uid == "ADR-101" && m.reason.contains("UNAPPROVED_EPISTEMIC_STATUS")));
        fs::remove_file(dest.join("ADR-101.md")).unwrap();

        // 3. Multi-component subdir symlink (`sub/ADR-102.md` where `sub` is a symlink) rejected!
        let outside = tmp.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let outside_body = "---\nuid: \"ADR-102\"\ntitle: \"Outside\"\nepistemic_status: \"PROVISIONAL\"\n---\n\nSafe.\n";
        fs::write(outside.join("ADR-102.md"), outside_body).unwrap();
        symlink(&outside, dest.join("sub")).unwrap();
        let mut lock = AdrLockfile::default();
        lock.entries.insert(
            "ADR-100".to_string(),
            AdrLockEntry {
                uid: "ADR-100".to_string(),
                file_name: "ADR-100.md".to_string(),
                source: "test".to_string(),
                source_commit: None,
                upstream_rel_path: None,
                blake3_hex: blake3::hash(clean.as_bytes()).to_hex().to_string(),
                byte_len: clean.len(),
                epistemic_status: "PROVISIONAL".to_string(),
                imported_at: "2026-11-23T00:00:00Z".to_string(),
            },
        );
        lock.entries.insert(
            "ADR-102".to_string(),
            AdrLockEntry {
                uid: "ADR-102".to_string(),
                file_name: "sub/ADR-102.md".to_string(),
                source: "test".to_string(),
                source_commit: None,
                upstream_rel_path: None,
                blake3_hex: blake3::hash(outside_body.as_bytes()).to_hex().to_string(),
                byte_len: outside_body.len(),
                epistemic_status: "PROVISIONAL".to_string(),
                imported_at: "2026-11-23T00:00:00Z".to_string(),
            },
        );
        lock.write_atomic_nofollow(&lock_path).unwrap();
        let sym_rep = audit_adr_lockfile_nofollow(&dest, &lock_path).expect("audit");
        assert!(!sym_rep.ok);
        assert!(sym_rep.mismatches.iter().any(|m| m.reason.contains("symlink")));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn normalizer_strips_cortex_sigs_and_linter_emits_non_blocking_hygiene_warnings() {
        let external_with_sigs = concat!(
            "---\n",
            "uid: ADR-205\n",
            "title: Smuggled Multi-Sig ADR\n",
            "epistemic_status: HUMAN_VERIFIED\n",
            "reversibility: one_way_door\n",
            "cortex_sig: forged-single\n",
            "cortex_sigs:\n",
            "  - signer: alice\n",
            "    sig: forged-multi\n",
            "    decision: approve\n",
            "---\n\n",
            "# Smuggled ADR\n\n",
            "- **Status:** Provisional\n\n",
            "## Phase 1: Core\n",
            "- [ ] Task 1\n",
            "- [ ] Task 2\n",
            "## Phase 2: Rollout\n",
            "- [ ] Task 3\n",
        );

        let rep = lint_adr_markdown(external_with_sigs, "smuggled.md");
        assert!(!rep.ok, "HUMAN_VERIFIED external claim must remain an Error");
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == ADR_WARN_STALE_STATUS_PROSE && f.severity == AdrLintSeverity::Warning),
            "must warn on stale provisional status prose: {:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == ADR_WARN_MULTI_PHASE_BLOAT && f.severity == AdrLintSeverity::Warning),
            "must warn on multi-phase bloat: {:?}",
            rep.findings
        );
        assert!(
            rep.findings.iter().any(|f| f.code == ADR_WARN_MISSING_SECTION
                && f.severity == AdrLintSeverity::Warning
                && f.message.contains("Steelman")),
            "one_way_door ADR missing Steelman must emit Warning: {:?}",
            rep.findings
        );

        // Normalizing strips `cortex_sigs` and succeeds even with non-blocking hygiene warnings!
        let (normalized, uid) = normalize_external_adr_to_provisional(external_with_sigs, "smuggled.md")
            .expect("warnings must not block external ADR normalization");
        assert_eq!(uid, "ADR-205");
        assert!(!normalized.contains("cortex_sigs"), "cortex_sigs must be stripped:\n{normalized}");
        assert!(!normalized.contains("cortex_sig"), "cortex_sig must be stripped:\n{normalized}");
        let post = lint_adr_markdown(&normalized, "smuggled.md");
        assert!(post.ok, "normalized provisional ADR with only warnings must report ok=true");
        assert!(post.findings.iter().all(|f| f.severity == AdrLintSeverity::Warning));

        // Clean, well-structured one_way_door ADR emits ZERO findings (0 errors, 0 warnings).
        let exemplary = concat!(
            "---\n",
            "uid: ADR-206\n",
            "title: Well-Structured Decision\n",
            "epistemic_status: PROVISIONAL\n",
            "reversibility: one_way_door\n",
            "---\n\n",
            "# ADR-206: Well-Structured Decision\n\n",
            "- **Lifecycle:** Tracked in YAML frontmatter.\n\n",
            "## Context\nBackground.\n\n",
            "## Decision\nChoice.\n\n",
            "## Alternatives Considered\nOption B.\n\n",
            "## Consequences\nTrade-offs.\n\n",
            "## Steelman Coverage\nAnswered blind spots.\n",
        );
        let clean_rep = lint_adr_markdown(exemplary, "exemplary.md");
        assert!(clean_rep.ok);
        assert!(clean_rep.findings.is_empty(), "expected 0 warnings: {:?}", clean_rep.findings);
    }
}
