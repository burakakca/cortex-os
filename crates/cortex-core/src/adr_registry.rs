//! Git-Native ADR Registry Core: Prompt-Injection & Trojan-Source Bidi Linter (`<= 64 KiB`),
//! `PROVISIONAL` Quarantine Normalizer, and `O_NOFOLLOW` `BLAKE3` `AdrLockfile` (`_cortex/adr.lock`).

#![forbid(unsafe_code)]

use crate::ipc_auth::constant_time_eq;
use crate::md_sync::parse_markdown_adr;
use crate::schema::EpistemicStatus;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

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

fn is_forbidden_bidi_or_zw_char(byte_idx: usize, ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200B}'..='\u{200F}'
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

/// Statically lint an ADR Markdown document for `<= 64 KiB` size, Trojan-Source bidi/zero-width
/// Unicode controls, prompt-injection directives, valid UID (`^[A-Z][A-Z0-9_-]{1,63}$`), and
/// unapproved external `HUMAN_VERIFIED` / `CONSTITUTIONAL` frontmatter claims.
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
/// `PROVISIONAL` and untrusted external stamps/signatures are stripped, failing closed on any
/// size, Unicode, prompt-injection, frontmatter, or UID lint violation.
pub fn normalize_external_adr_to_provisional(
    raw: &str,
    source_hint: &str,
) -> Result<(String, String), AdrLintReport> {
    let report = lint_adr_markdown(raw, source_hint);
    if report.findings.iter().any(|f| f.code != "UNAPPROVED_EPISTEMIC_STATUS") {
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

    for k in ["cortex_stamp", "stamped_blake3", "stamped_at", "cortex_sig", "cortex_signer"] {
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

/// Audit all locked ADRs in `lockfile_path` against `dest_dir` via `O_NOFOLLOW` + constant-time `BLAKE3`.
pub fn audit_adr_lockfile_nofollow(
    dest_dir: &Path,
    lockfile_path: &Path,
) -> Result<AdrAuditReport, AdrRegistryError> {
    let lock = AdrLockfile::load_nofollow(lockfile_path)?.ok_or_else(|| {
        AdrRegistryError::NotFound(format!("ADR lockfile not found: {}", lockfile_path.display()))
    })?;
    if let Ok(dmeta) = fs::symlink_metadata(dest_dir)
        && dmeta.file_type().is_symlink()
    {
        return Err(AdrRegistryError::Tamper(format!("ADR dest_dir `{}` is a symlink", dest_dir.display())));
    }

    let mut verified_count = 0usize;
    let mut mismatches = Vec::new();
    for (uid, entry) in &lock.entries {
        let rel = Path::new(&entry.file_name);
        if rel.is_absolute() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            mismatches.push(AdrAuditMismatch {
                uid: uid.clone(),
                file_name: entry.file_name.clone(),
                reason: "unsafe relative file_name traversal in adr.lock".to_string(),
            });
            continue;
        }
        match read_adr_bytes_nofollow(&dest_dir.join(rel), MAX_ADR_FILE_BYTES) {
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
                } else {
                    verified_count += 1;
                }
            }
            Err(e) => mismatches.push(AdrAuditMismatch {
                uid: uid.clone(),
                file_name: entry.file_name.clone(),
                reason: e.to_string(),
            }),
        }
    }
    Ok(AdrAuditReport {
        ok: mismatches.is_empty(),
        verified_count,
        mismatches,
    })
}
