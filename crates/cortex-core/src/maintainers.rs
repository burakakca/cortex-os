//! Team ADR maintainer registry (`_genesis/maintainers.toml`) parser and `SSHSIG` / deterministic
//! test-ring signature verifier (`D2`, zero external TOML/crypto crate dependencies).

#![forbid(unsafe_code)]

#[cfg(test)]
use crate::ipc_auth::constant_time_eq;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Upper bound (`64 KiB`) on `_genesis/maintainers.toml`.
pub const MAX_MAINTAINERS_TOML_BYTES: usize = 64 * 1024;

/// Maximum allowed length of the base64 public-key blob in `maintainers.toml`.
pub const MAX_SSH_PUBKEY_BLOB_LEN: usize = 4096;

/// Maximum number of `[[approval_policies]]` tables allowed in `_genesis/maintainers.toml` (`ADR-0004`).
pub const MAX_APPROVAL_POLICIES: usize = 64;

/// Maximum number of items per list (`scopes`, `path_globs`, `risk_tags`, `required_roles`, `veto_roles`) (`ADR-0004`).
pub const MAX_POLICY_LIST_ITEMS: usize = 64;

/// Maximum number of ADR signatures (`cortex_sig` + `cortex_sigs`) parsed/verified per ADR (`ADR-0004`).
pub const MAX_ADR_SIGNATURES: usize = 64;

/// Bounded verification timeout for each `ssh-keygen -Y verify` subprocess invocation (`ADR-0004`).
const SSH_KEYGEN_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// Allowed OpenSSH public-key algorithms for `allowed_signers` verification.
const ALLOWED_SSH_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Canonical OpenSSH `SSHSIG` namespace (`ssh-keygen -Y sign/verify -n cortex-adr-v1`).
pub const CORTEX_SSHSIG_NAMESPACE: &str = "cortex-adr-v1";

/// Domain-separated OpenSSH `SSHSIG` namespace for Git ADR veto signatures (`ADR-0004`).
pub const CORTEX_ADR_VETO_SSHSIG_NAMESPACE: &str = "cortex-adr-veto-v1";

/// Domain-separated OpenSSH `SSHSIG` namespace for HITL SQLite rejection/veto signatures (`ADR-0004`).
pub const CORTEX_HITL_REJECT_SSHSIG_NAMESPACE: &str = "cortex-hitl-reject-v1";

/// Hermetic deterministic keyed-BLAKE3 test-ring public-key prefix for sandboxed unit tests.
#[cfg(test)]
pub const TEST_RING_PUBKEY_PREFIX: &str = "test-blake3-v1:";

/// Hermetic deterministic keyed-BLAKE3 signature prefix (`test-blake3-sig-v1:<id>:<64-hex>`).
#[cfg(test)]
pub const TEST_RING_SIG_PREFIX: &str = "test-blake3-sig-v1:";

/// Hermetic deterministic keyed-BLAKE3 veto signature prefix (`test-blake3-veto-sig-v1:<id>:<64-hex>`).
#[cfg(test)]
pub const TEST_RING_VETO_SIG_PREFIX: &str = "test-blake3-veto-sig-v1:";

/// Hermetic deterministic keyed-BLAKE3 HITL reject signature prefix (`test-blake3-hitl-reject-sig-v1:<id>:<64-hex>`).
#[cfg(test)]
pub const TEST_RING_HITL_REJECT_SIG_PREFIX: &str = "test-blake3-hitl-reject-sig-v1:";

static SSHSIG_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Quorum returned by [`MaintainersRegistry::effective_quorum`] when a configured registry has
/// zero active maintainers: no approval count can reach it, so promotion fails closed.
pub const UNSATISFIABLE_QUORUM: usize = usize::MAX;

/// Allowlisted absolute locations of the system `ssh-keygen`. Ambient `PATH` is never consulted.
pub const TRUSTED_SSH_KEYGEN_PATHS: &[&str] = &["/usr/bin/ssh-keygen", "/bin/ssh-keygen"];

/// Validate that `candidate` is a root-owned, non-symlink regular file that is not group/world
/// writable, inside a root-owned directory that is not group/world writable.
pub fn validate_trusted_system_binary(candidate: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !candidate.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trusted binary path must be absolute",
        ));
    }
    let meta = fs::symlink_metadata(candidate)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular non-symlink file", candidate.display()),
        ));
    }
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.mode() & 0o111 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be root-owned, executable, and not group/world writable",
                candidate.display()
            ),
        ));
    }
    let parent = candidate.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "trusted binary has no parent")
    })?;
    let pmeta = fs::metadata(parent)?;
    if pmeta.uid() != 0 || pmeta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a root-owned directory that is not group/world writable",
                parent.display()
            ),
        ));
    }
    Ok(())
}

/// Resolve the first allowlisted, verified system `ssh-keygen` (never via `PATH`).
pub fn resolve_trusted_ssh_keygen_in(candidates: &[&str]) -> io::Result<PathBuf> {
    let mut last_err = None;
    for c in candidates {
        let p = Path::new(c);
        match validate_trusted_system_binary(p) {
            Ok(()) => return Ok(p.to_path_buf()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "no trusted ssh-keygen candidate")
    }))
}

/// Build a `Command` for the verified absolute system `ssh-keygen` with a scrubbed `PATH`.
pub fn trusted_ssh_keygen_command() -> io::Result<Command> {
    let bin = resolve_trusted_ssh_keygen_in(TRUSTED_SSH_KEYGEN_PATHS)?;
    let mut cmd = Command::new(bin);
    cmd.env("PATH", "/usr/bin:/bin");
    Ok(cmd)
}

/// Create an exclusive (`create`, never `recursive`) `0700` scratch directory with a CSPRNG
/// name under the system temp dir for SSHSIG verification material.
pub fn create_private_sshsig_tmp_dir(prefix: &str) -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    for _ in 0..8 {
        let nonce = crate::retrieval::generate_csprng_nonce_hex()?;
        let seq = SSHSIG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{prefix}_{nonce}_{seq}"));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&dir)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "sshsig scratch dir is not a real directory",
                    ));
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed creating unique sshsig scratch dir",
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainerEntry {
    pub id: String,
    pub name: String,
    pub role: String,
    pub pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_after: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

impl MaintainerEntry {
    /// Return `true` iff this maintainer key has not been revoked at `reference_iso`.
    pub fn is_active_at(&self, reference_iso: &str) -> bool {
        let Some(raw_cutoff) = self.revoked_after.as_deref().map(str::trim) else {
            return true;
        };
        if raw_cutoff.is_empty() {
            return true;
        }
        let ref_trimmed = reference_iso.trim();
        if ref_trimmed.is_empty() {
            return false;
        }
        let effective_cutoff = if raw_cutoff.len() == 10 {
            format!("{raw_cutoff}T23:59:59Z")
        } else {
            raw_cutoff.to_string()
        };
        ref_trimmed <= effective_cutoff.as_str()
    }

    /// Return `true` iff this maintainer holds repository-wide scope (omitted `scopes` or `"**"`).
    pub fn is_global_scope(&self) -> bool {
        is_global_scope_list(&self.scopes)
    }

    /// Return `true` iff this maintainer's `scopes` cover every glob/path in `target_paths`
    /// without any target path being broader than the maintainer's scope (`ADR-0004`).
    pub fn covers_target_paths(&self, target_paths: &[String]) -> bool {
        maintainer_scope_covers_target(&self.scopes, target_paths)
    }
}

/// Optional domain/risk-scoped approval and veto policy (`[[approval_policies]]` in `_genesis/maintainers.toml`, `ADR-0004`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPolicy {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_quorum: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub veto_roles: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainersRegistry {
    pub maintainers: Vec<MaintainerEntry>,
    #[serde(default)]
    pub quorum_two_way_door: Option<usize>,
    #[serde(default)]
    pub quorum_one_way_door: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_policies: Vec<ApprovalPolicy>,
}

/// Semantic decision bound to an ADR/HITL/relay cryptographic signature (`ADR-0004`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SignatureDecision {
    #[default]
    Approve,
    Veto,
}

impl SignatureDecision {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Veto => "veto",
        }
    }
}

/// Multi-signature YAML frontmatter entry (`cortex_sigs` in `MarkdownFrontmatter`, `ADR-0004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrSignatureEntry {
    pub signer: String,
    pub sig: String,
    #[serde(default)]
    pub decision: SignatureDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Target scope and risk metadata for evaluating `_genesis/maintainers.toml` RBAC/veto policies (`ADR-0004`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecisionScopeTarget<'a> {
    pub path_globs: &'a [String],
    pub risk_tags: &'a [String],
    pub is_high_risk: bool,
    pub is_constitutional: bool,
}

/// Effective merged governance policy produced by [`MaintainersRegistry::evaluate_effective_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveApprovalPolicy {
    pub matched_policy_names: Vec<String>,
    pub effective_min_quorum: usize,
    pub required_roles: BTreeSet<String>,
    pub veto_roles: BTreeSet<String>,
    pub eligible_maintainer_ids: BTreeSet<String>,
    pub eligible_vetoer_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsatisfiable_reason: Option<String>,
}

/// Fail-closed governance verdict produced by [`MaintainersRegistry::evaluate_decision_signatures`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum GovernanceVerdict {
    Approved {
        effective_policy: EffectiveApprovalPolicy,
        verified_approvers: BTreeSet<String>,
    },
    Vetoed {
        effective_policy: EffectiveApprovalPolicy,
        verified_approvers: BTreeSet<String>,
        verified_vetoers: BTreeSet<String>,
        reason: String,
    },
    Denied {
        effective_policy: EffectiveApprovalPolicy,
        verified_approvers: BTreeSet<String>,
        missing_roles: BTreeSet<String>,
        reason: String,
    },
}

impl GovernanceVerdict {
    pub fn is_approved(&self) -> bool {
        matches!(self, Self::Approved { .. })
    }

    pub fn is_vetoed(&self) -> bool {
        matches!(self, Self::Vetoed { .. })
    }

    pub fn effective_policy(&self) -> &EffectiveApprovalPolicy {
        match self {
            Self::Approved { effective_policy, .. }
            | Self::Vetoed { effective_policy, .. }
            | Self::Denied { effective_policy, .. } => effective_policy,
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Approved { .. } => None,
            Self::Vetoed { reason, .. } | Self::Denied { reason, .. } => Some(reason.as_str()),
        }
    }
}

/// Full cryptographic audit result returned by [`verify_adr_signatures_against_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrSignatureAuditResult {
    pub verdict: GovernanceVerdict,
    pub verified_approvers: BTreeSet<String>,
    pub verified_vetoers: BTreeSet<String>,
    pub rejected_entries: Vec<String>,
    pub truncated_excess_signatures: usize,
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn decode_toml_double_quoted(inner: &str) -> Result<String, String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return Err("unterminated escape in TOML string".to_string()),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_toml_string_val(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        decode_toml_double_quoted(&t[1..t.len() - 1])
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        Ok(t[1..t.len() - 1].to_string())
    } else if !t.is_empty() && !t.starts_with('[') && !t.contains(char::is_whitespace) {
        Ok(t.to_string())
    } else {
        Err(format!("invalid TOML string value: `{t}`"))
    }
}

fn find_unquoted_array_end(buf: &str, key: &str, start_line: usize) -> Result<Option<usize>, String> {
    if !buf.starts_with('[') {
        return Err(format!(
            "expected TOML string array `[...]` for `{key}` at line {start_line}"
        ));
    }
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in buf.char_indices().skip(1) {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '[' {
            return Err(format!(
                "nested array not permitted in `{key}` at line {start_line}"
            ));
        } else if ch == ']' {
            let tail = buf[idx + 1..].trim();
            if !tail.is_empty() {
                return Err(format!(
                    "unexpected trailing tokens `{tail}` after `]` in `{key}` at line {start_line}"
                ));
            }
            return Ok(Some(idx));
        }
    }
    if in_double || in_single {
        return Err(format!(
            "unterminated string literal in `{key}` array at line {start_line}"
        ));
    }
    Ok(None)
}

fn parse_toml_string_array_inner(
    inner: &str,
    key: &str,
    start_line: usize,
) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    let mut pos = 0usize;
    let bytes = inner.as_bytes();
    let len = bytes.len();

    while pos < len {
        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        let quote = bytes[pos];
        if quote != b'"' && quote != b'\'' {
            return Err(format!(
                "expected quoted string item in `{key}` array at line {start_line}"
            ));
        }
        let str_start = pos + 1;
        pos = str_start;
        let mut found_end = false;
        let mut escaped = false;
        while pos < len {
            let b = bytes[pos];
            if quote == b'"' {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    found_end = true;
                    break;
                }
            } else if b == b'\'' {
                found_end = true;
                break;
            }
            pos += 1;
        }
        if !found_end {
            return Err(format!(
                "unterminated string item in `{key}` array at line {start_line}"
            ));
        }
        let raw_inner = &inner[str_start..pos];
        pos += 1; // consume closing quote
        let val = if quote == b'"' {
            decode_toml_double_quoted(raw_inner)?
        } else {
            raw_inner.to_string()
        };
        if items.len() >= MAX_POLICY_LIST_ITEMS {
            return Err(format!(
                "`{key}` exceeds maximum {MAX_POLICY_LIST_ITEMS} items at line {start_line}"
            ));
        }
        items.push(val);

        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        if bytes[pos] != b',' {
            return Err(format!(
                "expected `,` or `]` after item in `{key}` array at line {start_line}"
            ));
        }
        pos += 1; // consume comma (trailing comma permitted)
    }

    Ok(items)
}

fn collect_toml_string_array(
    lines: &[&str],
    line_idx: &mut usize,
    v_raw: &str,
    key: &str,
) -> Result<Vec<String>, String> {
    let start_line = *line_idx + 1;
    let v_trimmed = v_raw.trim();
    if !v_trimmed.starts_with('[') {
        return Err(format!(
            "expected TOML string array `[...]` for `{key}` at line {start_line}"
        ));
    }
    let mut buf = v_trimmed.to_string();
    loop {
        if let Some(end_idx) = find_unquoted_array_end(&buf, key, start_line)? {
            return parse_toml_string_array_inner(&buf[1..end_idx], key, start_line);
        }
        if *line_idx + 1 >= lines.len() {
            return Err(format!(
                "unterminated TOML array `[...]` for `{key}` starting at line {start_line}"
            ));
        }
        *line_idx += 1;
        let next_clean = strip_toml_comment(lines[*line_idx]).trim();
        if !next_clean.is_empty() {
            buf.push('\n');
            buf.push_str(next_clean);
        }
    }
}

fn validate_scope_or_path_glob(raw: &str, field_name: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b == 0) || raw.chars().any(char::is_control) {
        return Err(format!(
            "forbidden NUL or control character in `{field_name}` entry"
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("blank entry in `{field_name}` is not allowed"));
    }
    if trimmed.contains('\\') {
        return Err(format!(
            "backslash not allowed in `{field_name}` glob `{trimmed}`"
        ));
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "`..` traversal segment not allowed in `{field_name}` glob `{trimmed}`"
        ));
    }
    if normalize_glob_segments(trimmed).is_none() {
        return Err(format!(
            "degenerate empty `{field_name}` glob `{trimmed}` is not allowed"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_non_blank_token(raw: &str, field_name: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b == 0) || raw.chars().any(char::is_control) {
        return Err(format!(
            "forbidden NUL or control character in `{field_name}` entry"
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("blank entry in `{field_name}` is not allowed"));
    }
    if trimmed.len() > 128 {
        return Err(format!("`{field_name}` entry `{trimmed}` exceeds 128 chars"));
    }
    Ok(trimmed.to_string())
}

fn is_valid_maintainer_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
}

fn has_forbidden_key_chars(pk: &str) -> bool {
    pk.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}')
            || (c.is_whitespace() && c != ' ')
    })
}

fn is_valid_base64_blob(blob: &str) -> bool {
    if blob.is_empty() || blob.len() > MAX_SSH_PUBKEY_BLOB_LEN {
        return false;
    }
    if !blob
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    let without_pad = blob.trim_end_matches('=');
    let pad_len = blob.len() - without_pad.len();
    !without_pad.is_empty() && pad_len <= 2 && !without_pad.contains('=')
}

/// Strictly parse an OpenSSH public key into canonical `(<key_type>, <base64_blob>)`,
/// rejecting newlines, NULs, tabs, control chars, OpenSSH options, unsupported key types,
/// and stripping any trailing comment field.
pub fn parse_canonical_ssh_pubkey(pk: &str) -> Option<(&str, &str)> {
    if has_forbidden_key_chars(pk) {
        return None;
    }
    let trimmed = pk.trim();
    let mut parts = trimmed.split(' ').filter(|s| !s.is_empty());
    let key_type = parts.next()?;
    let key_blob = parts.next()?;
    if !ALLOWED_SSH_KEY_TYPES.contains(&key_type) {
        return None;
    }
    if !is_valid_base64_blob(key_blob) {
        return None;
    }
    Some((key_type, key_blob))
}

fn is_valid_pubkey(pk: &str) -> bool {
    #[cfg(test)]
    {
        if parse_canonical_ssh_pubkey(pk).is_some() {
            return true;
        }
        if !has_forbidden_key_chars(pk)
            && let Some(hex) = pk.trim().strip_prefix(TEST_RING_PUBKEY_PREFIX)
        {
            return hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
        }
        false
    }
    #[cfg(not(test))]
    {
        parse_canonical_ssh_pubkey(pk).is_some()
    }
}

// ============================================================================
// Deterministic Glob Overlap (Symmetric) & Scope Containment (Asymmetric)
// ============================================================================

fn normalize_glob_segments(raw: &str) -> Option<Vec<&str>> {
    if raw.bytes().any(|b| b == 0) || raw.chars().any(char::is_control) || raw.contains('\\') {
        return None;
    }
    let mut trimmed = raw.trim();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed = trimmed.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        if seg == "**" && segs.last().copied() == Some("**") {
            continue;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        None
    } else {
        Some(segs)
    }
}

fn is_global_glob(raw: &str) -> bool {
    normalize_glob_segments(raw).is_some_and(|segs| segs.len() == 1 && segs[0] == "**")
}

fn is_global_scope_list(scopes: &[String]) -> bool {
    scopes.is_empty() || scopes.iter().any(|s| is_global_glob(s))
}

/// Exact symmetric DP checking whether two single-segment glob patterns (`*`, `?`, literals)
/// can match at least one common non-empty path segment (ASCII case-insensitive, matching `critic.rs`).
fn segment_patterns_overlap(a: &str, b: &str) -> bool {
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    let la = ca.len();
    let lb = cb.len();
    if la == 0 || lb == 0 {
        return false;
    }
    if la.saturating_mul(lb) > 4096 {
        return true; // fail closed for policy overlap on pathological inputs
    }
    let stride_j = lb + 1;
    let total_states = (la + 1) * stride_j * 2;
    let mut visited = vec![false; total_states];
    let idx = |i: usize, j: usize, ne: usize| ((i * stride_j) + j) * 2 + ne;

    let mut q = VecDeque::new();
    visited[idx(0, 0, 0)] = true;
    q.push_back((0usize, 0usize, 0usize));

    while let Some((i, j, ne)) = q.pop_front() {
        if i == la && j == lb && ne == 1 {
            return true;
        }
        let mut push = |ni: usize, nj: usize, nne: usize| {
            let k = idx(ni, nj, nne);
            if !visited[k] {
                visited[k] = true;
                q.push_back((ni, nj, nne));
            }
        };
        if i < la && ca[i] == '*' {
            push(i + 1, j, ne);
            if j < lb && cb[j] == '*' {
                if ne == 0 {
                    push(i, j, 1);
                }
            } else if j < lb {
                push(i, j + 1, 1);
            }
        }
        if j < lb && cb[j] == '*' {
            push(i, j + 1, ne);
            if i < la && ca[i] != '*' {
                push(i + 1, j, 1);
            }
        }
        if i < la
            && j < lb
            && ca[i] != '*'
            && cb[j] != '*'
            && (ca[i] == '?'
                || cb[j] == '?'
                || ca[i].eq_ignore_ascii_case(&cb[j])
                || ca[i].to_lowercase().eq(cb[j].to_lowercase()))
        {
            push(i + 1, j + 1, 1);
        }
    }
    false
}

/// Symmetric glob overlap predicate (`globs_overlap(a, b) == globs_overlap(b, a)`): returns `true`
/// iff there exists at least one concrete non-empty path matched by BOTH `a` and `b` (`ADR-0004`).
pub fn globs_overlap(a: &str, b: &str) -> bool {
    let (Some(pa), Some(pb)) = (normalize_glob_segments(a), normalize_glob_segments(b)) else {
        return false;
    };
    let la = pa.len();
    let lb = pb.len();
    let stride_j = lb + 1;
    let total_states = (la + 1) * stride_j * 2;
    let mut visited = vec![false; total_states];
    let idx = |i: usize, j: usize, ne: usize| ((i * stride_j) + j) * 2 + ne;

    let mut q = VecDeque::new();
    visited[idx(0, 0, 0)] = true;
    q.push_back((0usize, 0usize, 0usize));

    while let Some((i, j, ne)) = q.pop_front() {
        if i == la && j == lb && ne == 1 {
            return true;
        }
        let mut push = |ni: usize, nj: usize, nne: usize| {
            let k = idx(ni, nj, nne);
            if !visited[k] {
                visited[k] = true;
                q.push_back((ni, nj, nne));
            }
        };
        if i < la && pa[i] == "**" {
            push(i + 1, j, ne);
            if j < lb && pb[j] == "**" {
                if ne == 0 {
                    push(i, j, 1);
                }
            } else if j < lb {
                push(i, j + 1, 1);
            }
        }
        if j < lb && pb[j] == "**" {
            push(i, j + 1, ne);
            if i < la && pa[i] != "**" {
                push(i + 1, j, 1);
            }
        }
        if i < la
            && j < lb
            && pa[i] != "**"
            && pb[j] != "**"
            && segment_patterns_overlap(pa[i], pb[j])
        {
            push(i + 1, j + 1, 1);
        }
    }
    false
}

/// Sound fail-closed single-segment subsumption: returns `true` ONLY when every string matched by
/// `target_seg` is guaranteed to also match `scope_seg` (`L(target_seg) ⊆ L(scope_seg)`).
fn segment_subsumes(scope_seg: &str, target_seg: &str) -> bool {
    let sc: Vec<char> = scope_seg.chars().collect();
    let tc: Vec<char> = target_seg.chars().collect();
    let ls = sc.len();
    let lt = tc.len();
    if ls == 0 || lt == 0 || ls.saturating_mul(lt) > 4096 {
        return false;
    }
    let mut dp = vec![vec![false; lt + 1]; ls + 1];
    dp[ls][lt] = true;
    for si in (0..ls).rev() {
        if sc[si] == '*' {
            dp[si][lt] = dp[si + 1][lt];
        }
    }
    for si in (0..ls).rev() {
        for ti in (0..lt).rev() {
            dp[si][ti] = if sc[si] == '*' {
                dp[si + 1][ti] || dp[si][ti + 1]
            } else if tc[ti] == '*' {
                false
            } else if sc[si] == '?' {
                dp[si + 1][ti + 1]
            } else if tc[ti] == '?' {
                false
            } else {
                sc[si] == tc[ti] && dp[si + 1][ti + 1]
            };
        }
    }
    dp[0][0]
}

/// Sound fail-closed glob containment: returns `true` ONLY when every concrete path matched by
/// `target_glob` is guaranteed to also match `scope_glob` (`L(target_glob) ⊆ L(scope_glob)`).
fn glob_subsumes(scope_glob: &str, target_glob: &str) -> bool {
    let (Some(s_segs), Some(t_segs)) = (
        normalize_glob_segments(scope_glob),
        normalize_glob_segments(target_glob),
    ) else {
        return false;
    };
    let ls = s_segs.len();
    let lt = t_segs.len();
    let mut dp = vec![vec![false; lt + 1]; ls + 1];
    dp[ls][lt] = true;
    for si in (0..ls).rev() {
        if s_segs[si] == "**" {
            dp[si][lt] = dp[si + 1][lt];
        }
    }
    for si in (0..ls).rev() {
        for ti in (0..lt).rev() {
            dp[si][ti] = if s_segs[si] == "**" {
                dp[si + 1][ti] || dp[si][ti + 1]
            } else if t_segs[ti] == "**" {
                false
            } else {
                segment_subsumes(s_segs[si], t_segs[ti]) && dp[si + 1][ti + 1]
            };
        }
    }
    dp[0][0]
}

/// Asymmetric maintainer scope containment check (`ADR-0004`):
/// - Rejects any target path containing `..` traversal segments, NUL/control bytes, or `\`.
/// - Global maintainers (omitted `scopes` or containing `"**"`) cover all valid target paths
///   including unscoped (empty) global decisions.
/// - Scoped maintainers NEVER cover unscoped (empty) global targets; for scoped targets, EVERY
///   target glob/path must be strictly subsumed by at least one maintainer scope (`L(target) ⊆ L(scope)`).
pub fn maintainer_scope_covers_target(scopes: &[String], target_paths: &[String]) -> bool {
    let mut clean_targets: Vec<&str> = Vec::new();
    for raw in target_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if normalize_glob_segments(trimmed).is_none() {
            return false;
        }
        clean_targets.push(trimmed);
    }
    if is_global_scope_list(scopes) {
        return true;
    }
    if clean_targets.is_empty() {
        return false;
    }
    clean_targets
        .iter()
        .all(|t| scopes.iter().any(|s| glob_subsumes(s, t)))
}

#[derive(Default)]
struct DraftMaintainer {
    id: String,
    name: String,
    role: String,
    pubkey: String,
    revoked_after: Option<String>,
    scopes: Option<Vec<String>>,
    seen_keys: HashSet<String>,
}

#[derive(Default)]
struct DraftApprovalPolicy {
    name: String,
    path_globs: Vec<String>,
    risk_tags: Vec<String>,
    min_quorum: Option<usize>,
    required_roles: Vec<String>,
    veto_roles: Vec<String>,
    seen_keys: HashSet<String>,
}

enum ParseSection {
    TopLevel,
    Maintainer(DraftMaintainer),
    ApprovalPolicy(DraftApprovalPolicy),
}

impl MaintainersRegistry {
    /// Deterministic zero-dependency parser for `_genesis/maintainers.toml` (`[[maintainers]]`
    /// and optional `[[approval_policies]]`, fail-closed on unknown tables/keys/malformed bounds).
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_MAINTAINERS_TOML_BYTES {
            return Err(format!(
                "maintainers.toml exceeds {MAX_MAINTAINERS_TOML_BYTES} bytes limit"
            ));
        }

        let mut maintainers = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut approval_policies = Vec::new();
        let mut seen_policy_names = HashSet::new();
        let mut seen_top_keys = HashSet::new();
        let mut quorum_two_way_door = None;
        let mut quorum_one_way_door = None;
        let mut section = ParseSection::TopLevel;

        let flush_section = |sec: &mut ParseSection,
                             out_maint: &mut Vec<MaintainerEntry>,
                             seen_m: &mut HashSet<String>,
                             out_pol: &mut Vec<ApprovalPolicy>,
                             seen_p: &mut HashSet<String>|
         -> Result<(), String> {
            match std::mem::replace(sec, ParseSection::TopLevel) {
                ParseSection::TopLevel => Ok(()),
                ParseSection::Maintainer(draft) => {
                    if !is_valid_maintainer_id(&draft.id) {
                        return Err(format!("invalid or missing maintainer `id`: `{}`", draft.id));
                    }
                    if !seen_m.insert(draft.id.clone()) {
                        return Err(format!(
                            "duplicate maintainer `id` in maintainers.toml: `{}`",
                            draft.id
                        ));
                    }
                    if !is_valid_pubkey(&draft.pubkey) {
                        return Err(format!(
                            "unsupported or malformed `pubkey` for maintainer `{}`",
                            draft.id
                        ));
                    }
                    let canonical_pk = match parse_canonical_ssh_pubkey(&draft.pubkey) {
                        Some((kt, kb)) => format!("{kt} {kb}"),
                        None => draft.pubkey.trim().to_string(),
                    };
                    let role_clean = if draft.role.trim().is_empty() {
                        "maintainer".to_string()
                    } else {
                        validate_non_blank_token(&draft.role, "role")?
                    };
                    let scopes = match draft.scopes {
                        None => Vec::new(),
                        Some(raw_scopes) => {
                            if raw_scopes.is_empty() {
                                return Err(format!(
                                    "explicit empty `scopes = []` is not permitted for maintainer `{}` (omit `scopes` for global scope)",
                                    draft.id
                                ));
                            }
                            if raw_scopes.len() > MAX_POLICY_LIST_ITEMS {
                                return Err(format!(
                                    "`scopes` for maintainer `{}` exceeds {MAX_POLICY_LIST_ITEMS} items",
                                    draft.id
                                ));
                            }
                            let mut validated = Vec::with_capacity(raw_scopes.len());
                            for s in raw_scopes {
                                validated.push(validate_scope_or_path_glob(&s, "scopes")?);
                            }
                            validated
                        }
                    };
                    out_maint.push(MaintainerEntry {
                        name: if draft.name.is_empty() {
                            draft.id.clone()
                        } else {
                            draft.name
                        },
                        role: role_clean,
                        id: draft.id,
                        pubkey: canonical_pk,
                        revoked_after: draft.revoked_after.filter(|s| !s.trim().is_empty()),
                        scopes,
                    });
                    Ok(())
                }
                ParseSection::ApprovalPolicy(draft) => {
                    if out_pol.len() >= MAX_APPROVAL_POLICIES {
                        return Err(format!(
                            "`[[approval_policies]]` exceeds maximum {MAX_APPROVAL_POLICIES} policies"
                        ));
                    }
                    let name = validate_non_blank_token(&draft.name, "approval_policies.name")?;
                    if !seen_p.insert(name.clone()) {
                        return Err(format!(
                            "duplicate `[[approval_policies]]` name in maintainers.toml: `{name}`"
                        ));
                    }
                    let mut path_globs = Vec::with_capacity(draft.path_globs.len());
                    for g in draft.path_globs {
                        path_globs.push(validate_scope_or_path_glob(
                            &g,
                            "approval_policies.path_globs",
                        )?);
                    }
                    let mut risk_tags = Vec::with_capacity(draft.risk_tags.len());
                    for t in draft.risk_tags {
                        risk_tags.push(validate_non_blank_token(&t, "approval_policies.risk_tags")?);
                    }
                    let mut required_roles = Vec::with_capacity(draft.required_roles.len());
                    for r in draft.required_roles {
                        required_roles.push(validate_non_blank_token(
                            &r,
                            "approval_policies.required_roles",
                        )?);
                    }
                    let mut veto_roles = Vec::with_capacity(draft.veto_roles.len());
                    for r in draft.veto_roles {
                        veto_roles.push(validate_non_blank_token(
                            &r,
                            "approval_policies.veto_roles",
                        )?);
                    }
                    if draft.min_quorum == Some(0) {
                        return Err(format!(
                            "`min_quorum = 0` is not permitted in [[approval_policies]] `{name}`"
                        ));
                    }
                    out_pol.push(ApprovalPolicy {
                        name,
                        path_globs,
                        risk_tags,
                        min_quorum: draft.min_quorum,
                        required_roles,
                        veto_roles,
                    });
                    Ok(())
                }
            }
        };

        let lines: Vec<&str> = raw.lines().collect();
        let mut idx = 0usize;
        while idx < lines.len() {
            let line_no = idx + 1;
            let clean = strip_toml_comment(lines[idx]).trim();
            if clean.is_empty() {
                idx += 1;
                continue;
            }
            if clean == "[[maintainers]]" {
                flush_section(
                    &mut section,
                    &mut maintainers,
                    &mut seen_ids,
                    &mut approval_policies,
                    &mut seen_policy_names,
                )?;
                section = ParseSection::Maintainer(DraftMaintainer::default());
                idx += 1;
                continue;
            }
            if clean == "[[approval_policies]]" {
                flush_section(
                    &mut section,
                    &mut maintainers,
                    &mut seen_ids,
                    &mut approval_policies,
                    &mut seen_policy_names,
                )?;
                section = ParseSection::ApprovalPolicy(DraftApprovalPolicy::default());
                idx += 1;
                continue;
            }
            if clean.starts_with('[') {
                return Err(format!(
                    "unsupported TOML table header at line {line_no}: `{clean}` (only `[[maintainers]]` and `[[approval_policies]]` are allowed)"
                ));
            }
            let Some((k_raw, v_raw)) = clean.split_once('=') else {
                return Err(format!("expected `key = value` at line {line_no}: `{clean}`"));
            };
            let key = k_raw.trim();

            match &mut section {
                ParseSection::TopLevel => {
                    if !seen_top_keys.insert(key.to_string()) {
                        return Err(format!(
                            "duplicate top-level key `{key}` in maintainers.toml at line {line_no}"
                        ));
                    }
                    match key {
                        "version" => {
                            let val_str = parse_toml_string_val(v_raw)?;
                            let _ = validate_non_blank_token(&val_str, "version")?;
                        }
                        "quorum_two_way_door" | "quorum_one_way_door" => {
                            let val_str = parse_toml_string_val(v_raw)?;
                            let q = val_str.parse::<usize>().map_err(|_| {
                                format!("invalid `{key}` at line {line_no}: `{val_str}`")
                            })?;
                            if q == 0 {
                                return Err(format!(
                                    "`{key} = 0` is not permitted at line {line_no} (must be >= 1)"
                                ));
                            }
                            if key == "quorum_two_way_door" {
                                quorum_two_way_door = Some(q);
                            } else {
                                quorum_one_way_door = Some(q);
                            }
                        }
                        "quorum" => {
                            return Err(format!(
                                "unknown top-level key `quorum` at line {line_no}; replace with `quorum_two_way_door` and/or `quorum_one_way_door`"
                            ));
                        }
                        other => {
                            return Err(format!(
                                "unknown top-level key `{other}` in maintainers.toml at line {line_no} (allowed: `version`, `quorum_two_way_door`, `quorum_one_way_door`)"
                            ));
                        }
                    }
                }
                ParseSection::Maintainer(draft) => {
                    if !draft.seen_keys.insert(key.to_string()) {
                        return Err(format!(
                            "duplicate key `{key}` in [[maintainers]] at line {line_no}"
                        ));
                    }
                    match key {
                        "id" => draft.id = parse_toml_string_val(v_raw)?,
                        "name" => draft.name = parse_toml_string_val(v_raw)?,
                        "role" => draft.role = parse_toml_string_val(v_raw)?,
                        "pubkey" => draft.pubkey = parse_toml_string_val(v_raw)?,
                        "revoked_after" => draft.revoked_after = Some(parse_toml_string_val(v_raw)?),
                        "scopes" => {
                            draft.scopes =
                                Some(collect_toml_string_array(&lines, &mut idx, v_raw, "scopes")?);
                        }
                        other => {
                            return Err(format!(
                                "unknown key `{other}` in [[maintainers]] at line {line_no}"
                            ));
                        }
                    }
                }
                ParseSection::ApprovalPolicy(draft) => {
                    if !draft.seen_keys.insert(key.to_string()) {
                        return Err(format!(
                            "duplicate key `{key}` in [[approval_policies]] at line {line_no}"
                        ));
                    }
                    match key {
                        "name" => draft.name = parse_toml_string_val(v_raw)?,
                        "path_globs" => {
                            draft.path_globs = collect_toml_string_array(
                                &lines,
                                &mut idx,
                                v_raw,
                                "path_globs",
                            )?;
                        }
                        "risk_tags" => {
                            draft.risk_tags =
                                collect_toml_string_array(&lines, &mut idx, v_raw, "risk_tags")?;
                        }
                        "min_quorum" => {
                            let val_str = parse_toml_string_val(v_raw)?;
                            let q = val_str.parse::<usize>().map_err(|_| {
                                format!("invalid `min_quorum` at line {line_no}: `{val_str}`")
                            })?;
                            if q == 0 {
                                return Err(format!(
                                    "`min_quorum = 0` is not permitted in [[approval_policies]] at line {line_no}"
                                ));
                            }
                            draft.min_quorum = Some(q);
                        }
                        "required_roles" => {
                            draft.required_roles = collect_toml_string_array(
                                &lines,
                                &mut idx,
                                v_raw,
                                "required_roles",
                            )?;
                        }
                        "veto_roles" => {
                            draft.veto_roles = collect_toml_string_array(
                                &lines,
                                &mut idx,
                                v_raw,
                                "veto_roles",
                            )?;
                        }
                        other => {
                            return Err(format!(
                                "unknown key `{other}` in [[approval_policies]] at line {line_no}"
                            ));
                        }
                    }
                }
            }
            idx += 1;
        }

        flush_section(
            &mut section,
            &mut maintainers,
            &mut seen_ids,
            &mut approval_policies,
            &mut seen_policy_names,
        )?;
        Ok(Self {
            maintainers,
            quorum_two_way_door,
            quorum_one_way_door,
            approval_policies,
        })
    }

    /// Number of maintainers whose keys are active (not revoked) at `now_iso`.
    pub fn active_count(&self, now_iso: &str) -> usize {
        self.maintainers.iter().filter(|m| m.is_active_at(now_iso)).count()
    }

    /// Return the effective M-of-N HITL quorum required at `now_iso`.
    ///
    /// Fails closed: when a registry is configured but has zero active maintainers, the
    /// returned quorum is [`UNSATISFIABLE_QUORUM`] so no approval count can ever satisfy it
    /// (never silently dropping to an unsigned 1-of-N).
    pub fn effective_quorum(&self, is_high_risk: bool, now_iso: &str) -> usize {
        let active = self.active_count(now_iso);
        if active == 0 {
            return UNSATISFIABLE_QUORUM;
        }
        if !is_high_risk {
            self.quorum_two_way_door.unwrap_or(1).max(1)
        } else if let Some(q) = self.quorum_one_way_door {
            q.max(1)
        } else if active >= 2 {
            2
        } else {
            1
        }
    }

    /// Single Source-of-Truth policy evaluator (`ADR-0004`): matches all applicable
    /// `[[approval_policies]]` against `target`, computes the most-restrictive union of quorum,
    /// `required_roles`, and `veto_roles` while monotonically honoring `policy_lock_quorum_floor`,
    /// resolves active scope-eligible maintainers at trusted `now_iso`, and flags unsatisfiable
    /// policies fail-closed.
    pub fn evaluate_effective_policy(
        &self,
        target: &DecisionScopeTarget<'_>,
        policy_lock_quorum_floor: usize,
        now_iso: &str,
    ) -> EffectiveApprovalPolicy {
        let effective_high_risk = target.is_high_risk || target.is_constitutional;
        let base_quorum = self.effective_quorum(effective_high_risk, now_iso);

        let mut target_risk_set: BTreeSet<String> = target
            .risk_tags
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        target_risk_set.insert(if effective_high_risk {
            "one_way_door".to_string()
        } else {
            "two_way_door".to_string()
        });
        if target.is_constitutional {
            target_risk_set.insert("constitutional".to_string());
        }

        let clean_target_paths: Vec<String> = target
            .path_globs
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let target_paths_malformed = clean_target_paths
            .iter()
            .any(|p| normalize_glob_segments(p).is_none());

        let mut matched_policy_names = Vec::new();
        let mut policy_min_quorum_max = 1usize;
        let mut required_roles = BTreeSet::new();
        let mut veto_roles = BTreeSet::new();

        for policy in &self.approval_policies {
            let path_matches = policy.path_globs.is_empty()
                || clean_target_paths.is_empty()
                || target_paths_malformed
                || policy
                    .path_globs
                    .iter()
                    .any(|pg| clean_target_paths.iter().any(|tg| globs_overlap(pg, tg)));
            let risk_matches = policy.risk_tags.is_empty()
                || policy
                    .risk_tags
                    .iter()
                    .any(|rt| target_risk_set.contains(&rt.trim().to_ascii_lowercase()));
            if path_matches && risk_matches {
                matched_policy_names.push(policy.name.clone());
                if let Some(q) = policy.min_quorum {
                    policy_min_quorum_max = policy_min_quorum_max.max(q);
                }
                for r in &policy.required_roles {
                    let norm = r.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        required_roles.insert(norm);
                    }
                }
                for r in &policy.veto_roles {
                    let norm = r.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        veto_roles.insert(norm);
                    }
                }
            }
        }

        let effective_min_quorum = if base_quorum == UNSATISFIABLE_QUORUM {
            UNSATISFIABLE_QUORUM
        } else {
            base_quorum
                .max(policy_lock_quorum_floor.max(1))
                .max(policy_min_quorum_max)
        };

        let mut eligible_maintainer_ids = BTreeSet::new();
        let mut eligible_vetoer_ids = BTreeSet::new();
        let mut eligible_roles = BTreeSet::new();

        for m in &self.maintainers {
            if !m.is_active_at(now_iso) {
                continue;
            }
            if !maintainer_scope_covers_target(&m.scopes, &clean_target_paths) {
                continue;
            }
            let role_norm = m.role.trim().to_ascii_lowercase();
            eligible_maintainer_ids.insert(m.id.clone());
            eligible_roles.insert(role_norm.clone());
            if veto_roles.contains(&role_norm) {
                eligible_vetoer_ids.insert(m.id.clone());
            }
        }

        let unsatisfiable_reason = if target_paths_malformed {
            Some("UNSATISFIABLE_QUORUM: target path_globs contains forbidden traversal/control sequence".to_string())
        } else if effective_min_quorum == UNSATISFIABLE_QUORUM || self.active_count(now_iso) == 0 {
            Some("UNSATISFIABLE_QUORUM: zero active maintainers in registry".to_string())
        } else if eligible_maintainer_ids.len() < effective_min_quorum {
            Some(format!(
                "UNSATISFIABLE_QUORUM: effective_min_quorum={effective_min_quorum} exceeds {} active scope-eligible maintainer(s)",
                eligible_maintainer_ids.len()
            ))
        } else {
            let missing: Vec<String> = required_roles
                .iter()
                .filter(|r| !eligible_roles.contains(r.as_str()))
                .cloned()
                .collect();
            if missing.is_empty() {
                None
            } else {
                Some(format!(
                    "MISSING_REQUIRED_ROLE: no active scope-eligible maintainer holds required role(s): {}",
                    missing.join(", ")
                ))
            }
        };

        EffectiveApprovalPolicy {
            matched_policy_names,
            effective_min_quorum,
            required_roles,
            veto_roles,
            eligible_maintainer_ids,
            eligible_vetoer_ids,
            unsatisfiable_reason,
        }
    }

    /// Evaluate cryptographically verified approver and vetoer IDs against the effective policy
    /// with strict deny-overrides-allow veto precedence, `now_iso` revocation checks, asymmetric
    /// maintainer scope enforcement, `BTreeSet` distinct-signer deduplication, and fail-closed
    /// unsatisfiability detection (`ADR-0004`).
    pub fn evaluate_decision_signatures(
        &self,
        target: &DecisionScopeTarget<'_>,
        policy_lock_quorum_floor: usize,
        now_iso: &str,
        verified_approvers: &[String],
        verified_vetoers: &[String],
    ) -> GovernanceVerdict {
        let effective_policy =
            self.evaluate_effective_policy(target, policy_lock_quorum_floor, now_iso);

        let eligible_approvers: BTreeSet<String> = verified_approvers
            .iter()
            .map(|id| id.trim())
            .filter(|id| effective_policy.eligible_maintainer_ids.contains(*id))
            .map(ToOwned::to_owned)
            .collect();

        let eligible_vetoers: BTreeSet<String> = verified_vetoers
            .iter()
            .map(|id| id.trim())
            .filter(|id| effective_policy.eligible_vetoer_ids.contains(*id))
            .map(ToOwned::to_owned)
            .collect();

        // Deny-overrides-allow: any single verified authorized veto unconditionally blocks.
        if !eligible_vetoers.is_empty() {
            let veto_list: Vec<&str> = eligible_vetoers.iter().map(String::as_str).collect();
            let reason = format!(
                "VETOED_BY_MAINTAINER: blocked by authorized vetoer(s): {}",
                veto_list.join(", ")
            );
            return GovernanceVerdict::Vetoed {
                effective_policy,
                verified_approvers: eligible_approvers,
                verified_vetoers: eligible_vetoers,
                reason,
            };
        }

        let mut approved_roles = BTreeSet::new();
        for m in &self.maintainers {
            if eligible_approvers.contains(&m.id) {
                approved_roles.insert(m.role.trim().to_ascii_lowercase());
            }
        }
        let missing_roles: BTreeSet<String> = effective_policy
            .required_roles
            .iter()
            .filter(|r| !approved_roles.contains(r.as_str()))
            .cloned()
            .collect();

        if let Some(reason) = effective_policy.unsatisfiable_reason.clone() {
            return GovernanceVerdict::Denied {
                effective_policy,
                verified_approvers: eligible_approvers,
                missing_roles,
                reason,
            };
        }

        if !missing_roles.is_empty() {
            let missing_list: Vec<&str> = missing_roles.iter().map(String::as_str).collect();
            let reason = format!(
                "MISSING_REQUIRED_ROLE: missing approval(s) from required role(s): {}",
                missing_list.join(", ")
            );
            return GovernanceVerdict::Denied {
                effective_policy,
                verified_approvers: eligible_approvers,
                missing_roles,
                reason,
            };
        }

        if eligible_approvers.len() < effective_policy.effective_min_quorum {
            let reason = format!(
                "INSUFFICIENT_QUORUM: got {} active scope-eligible approval(s), require {}",
                eligible_approvers.len(),
                effective_policy.effective_min_quorum
            );
            return GovernanceVerdict::Denied {
                effective_policy,
                verified_approvers: eligible_approvers,
                missing_roles,
                reason,
            };
        }

        GovernanceVerdict::Approved {
            effective_policy,
            verified_approvers: eligible_approvers,
        }
    }

    /// Load `<workspace_root>/_genesis/maintainers.toml` via `O_NOFOLLOW | O_NONBLOCK`.
    pub fn load_from_workspace_nofollow(workspace_root: &Path) -> io::Result<Option<Self>> {
        let genesis = workspace_root.join("_genesis");
        match fs::symlink_metadata(&genesis) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "_genesis must be a non-symlink directory",
                ));
            }
            Ok(_) => {}
        }

        let toml_path = genesis.join("maintainers.toml");
        match fs::symlink_metadata(&toml_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "_genesis/maintainers.toml must be a regular non-symlink file",
                ));
            }
            Ok(_) => {}
        }

        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&toml_path)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() || meta.len() > MAX_MAINTAINERS_TOML_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "_genesis/maintainers.toml invalid or exceeds 64 KiB cap",
            ));
        }
        let mut buf = Vec::with_capacity(meta.len() as usize + 1);
        (&mut f)
            .take((MAX_MAINTAINERS_TOML_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_MAINTAINERS_TOML_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "_genesis/maintainers.toml read exceeded 64 KiB cap",
            ));
        }
        let text =
            String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let parsed = Self::from_toml_str(&text)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        Ok(Some(parsed))
    }
}

/// Walk up from `md_path.parent()` (up to 32 ancestors) to locate the enclosing Git repository
/// root (non-symlink `.git`), then load `_genesis/maintainers.toml` STRICTLY from that Git root.
/// Nested subdirectory `_genesis/maintainers.toml` files are never loaded, and paths outside any
/// Git repository return `Ok(None)`.
pub fn find_ancestor_maintainers_nofollow(md_path: &Path) -> io::Result<Option<MaintainersRegistry>> {
    let start = md_path.parent().unwrap_or_else(|| Path::new("."));
    let mut cursor: PathBuf = if start.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        start.to_path_buf()
    };

    let mut git_root: Option<PathBuf> = None;
    for _ in 0..32 {
        let dot_git = cursor.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git)
            && !meta.file_type().is_symlink()
            && (meta.file_type().is_dir() || meta.file_type().is_file())
        {
            git_root = Some(cursor);
            break;
        }
        if !cursor.pop() {
            break;
        }
    }

    let Some(root) = git_root else {
        return Ok(None);
    };
    MaintainersRegistry::load_from_workspace_nofollow(&root)
}

/// Canonical byte payload signed by `SSHSIG` (`ssh-keygen -Y sign -n cortex-adr-v1`).
pub fn canonical_adr_signing_payload(uid: &str, stamped_blake3: &str) -> String {
    format!(
        "{CORTEX_SSHSIG_NAMESPACE}\nuid:{}\nstamped_blake3:{}\n",
        uid.trim(),
        stamped_blake3.trim().to_ascii_lowercase()
    )
}

/// Domain-separated canonical byte payload for Git ADR vetoes (`ssh-keygen -Y sign -n cortex-adr-veto-v1`, `ADR-0004`).
pub fn canonical_adr_veto_signing_payload(uid: &str, stamped_blake3: &str) -> String {
    format!(
        "{CORTEX_ADR_VETO_SSHSIG_NAMESPACE}\nuid:{}\nstamped_blake3:{}\n",
        uid.trim(),
        stamped_blake3.trim().to_ascii_lowercase()
    )
}

/// Domain-separated canonical byte payload for SQLite HITL rejections/vetoes
/// (`ssh-keygen -Y sign -n cortex-hitl-reject-v1`, `ADR-0004`).
pub fn canonical_hitl_reject_signing_payload(
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
    reviewer_id: &str,
) -> String {
    format!(
        "{CORTEX_HITL_REJECT_SSHSIG_NAMESPACE}\nmutation_id:{}\ntarget_uid:{}\ncontent_blake3:{}\nreviewer_id:{}\n",
        mutation_id.trim(),
        target_uid.trim(),
        content_blake3.trim().to_ascii_lowercase(),
        reviewer_id.trim(),
    )
}

/// Security-relevant ADR frontmatter attributes that a maintainer signature must cover in
/// addition to the body digest (absent attributes are bound as empty strings; `path_globs`
/// and `risk_tags` are bound conditionally whenever non-empty so existing unscoped
/// `ADR-0001`..`ADR-0003` digests remain 100% bit-for-bit stable per `ADR-0003`/`ADR-0004`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdrSignedMetadata<'a> {
    pub title: &'a str,
    pub node_type: &'a str,
    pub reversibility: &'a str,
    pub sensitivity: &'a str,
    pub path_globs: &'a [String],
    pub risk_tags: &'a [String],
    pub supersedes: &'a [String],
}

/// Domain-separated BLAKE3 digest binding the ADR body digest (`stamped_blake3`) to its
/// `title`, `node_type`, `reversibility`, `sensitivity`, and (when non-empty) `path_globs`,
/// `risk_tags`, and sorted/deduplicated `supersedes` frontmatter. ADR signatures are produced
/// and verified over `(uid, adr_frontmatter_bound_digest(..))`, so editing any bound attribute
/// after signing invalidates `cortex_sig` / `cortex_sigs`.
pub fn adr_frontmatter_bound_digest(stamped_blake3: &str, meta: &AdrSignedMetadata<'_>) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-adr-frontmatter-v2\n");
    for (k, v) in [
        ("stamped_blake3", stamped_blake3.trim().to_ascii_lowercase()),
        ("title", meta.title.trim().to_string()),
        ("node_type", meta.node_type.trim().to_string()),
        ("reversibility", meta.reversibility.trim().to_string()),
        ("sensitivity", meta.sensitivity.trim().to_string()),
    ] {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.len().to_string().as_bytes());
        h.update(b":");
        h.update(v.as_bytes());
        h.update(b"\n");
    }
    let clean_globs: Vec<&str> = meta
        .path_globs
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if !clean_globs.is_empty() {
        let joined = clean_globs.join("\0");
        h.update(b"path_globs=");
        h.update(joined.len().to_string().as_bytes());
        h.update(b":");
        h.update(joined.as_bytes());
        h.update(b"\n");
    }
    let clean_risk_tags: Vec<&str> = meta
        .risk_tags
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if !clean_risk_tags.is_empty() {
        let joined = clean_risk_tags.join("\0");
        h.update(b"risk_tags=");
        h.update(joined.len().to_string().as_bytes());
        h.update(b":");
        h.update(joined.as_bytes());
        h.update(b"\n");
    }
    let mut clean_supersedes: Vec<&str> = meta
        .supersedes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    clean_supersedes.sort_unstable();
    clean_supersedes.dedup();
    if !clean_supersedes.is_empty() {
        let joined = clean_supersedes.join("\0");
        h.update(b"supersedes=");
        h.update(joined.len().to_string().as_bytes());
        h.update(b":");
        h.update(joined.as_bytes());
        h.update(b"\n");
    }
    h.finalize().to_hex().to_string()
}

#[cfg(test)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
pub fn format_test_ring_pubkey(key: &[u8; 32]) -> String {
    format!("{TEST_RING_PUBKEY_PREFIX}{}", hex_encode(key))
}

/// Deterministic keyed-BLAKE3 test-ring approve signer for hermetic `cortex-core` unit tests only.
#[cfg(test)]
pub fn sign_adr_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    uid: &str,
    stamped_blake3: &str,
) -> String {
    let payload = canonical_adr_signing_payload(uid, stamped_blake3);
    let mac = blake3::keyed_hash(key, payload.as_bytes());
    format!(
        "{TEST_RING_SIG_PREFIX}{}:{}",
        maintainer_id.trim(),
        mac.to_hex()
    )
}

/// Deterministic keyed-BLAKE3 test-ring veto signer for hermetic `cortex-core` unit tests only.
#[cfg(test)]
pub fn sign_adr_veto_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    uid: &str,
    stamped_blake3: &str,
) -> String {
    let payload = canonical_adr_veto_signing_payload(uid, stamped_blake3);
    let mac = blake3::keyed_hash(key, payload.as_bytes());
    format!(
        "{TEST_RING_VETO_SIG_PREFIX}{}:{}",
        maintainer_id.trim(),
        mac.to_hex()
    )
}

/// Deterministic keyed-BLAKE3 test-ring HITL reject signer for hermetic `cortex-core` unit tests only.
#[cfg(test)]
pub fn sign_hitl_reject_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
) -> String {
    let payload =
        canonical_hitl_reject_signing_payload(mutation_id, target_uid, content_blake3, maintainer_id);
    let mac = blake3::keyed_hash(key, payload.as_bytes());
    format!(
        "{TEST_RING_HITL_REJECT_SIG_PREFIX}{}:{}",
        maintainer_id.trim(),
        mac.to_hex()
    )
}

fn sign_payload_ssh_keygen(
    privkey_path: &Path,
    namespace: &str,
    payload: &str,
) -> io::Result<String> {
    let meta = fs::symlink_metadata(privkey_path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlink or non-regular signing key: {}",
                privkey_path.display()
            ),
        ));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(privkey_path)?;
    drop(f);

    let mut child = trusted_ssh_keygen_command()?
        .args(["-Y", "sign", "-q", "-f"])
        .arg(privkey_path)
        .args(["-n", namespace])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(payload.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    String::from_utf8(out.stdout)
        .map(|s| s.trim().to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Sign `(uid, stamped_blake3)` with an Ed25519 SSH private key via `ssh-keygen -Y sign -n cortex-adr-v1`.
pub fn sign_adr_ssh_keygen(
    privkey_path: &Path,
    uid: &str,
    stamped_blake3: &str,
) -> io::Result<String> {
    let payload = canonical_adr_signing_payload(uid, stamped_blake3);
    sign_payload_ssh_keygen(privkey_path, CORTEX_SSHSIG_NAMESPACE, &payload)
}

/// Sign a domain-separated Git ADR veto over `(uid, stamped_blake3)` via `ssh-keygen -Y sign -n cortex-adr-veto-v1`.
pub fn sign_adr_veto_sshsig(
    privkey_path: &Path,
    uid: &str,
    stamped_blake3: &str,
) -> io::Result<String> {
    let payload = canonical_adr_veto_signing_payload(uid, stamped_blake3);
    sign_payload_ssh_keygen(privkey_path, CORTEX_ADR_VETO_SSHSIG_NAMESPACE, &payload)
}

/// Sign a domain-separated SQLite HITL rejection/veto over `(mutation_id, target_uid, content_blake3, reviewer_id)`
/// via `ssh-keygen -Y sign -n cortex-hitl-reject-v1`.
pub fn sign_hitl_reject_sshsig(
    privkey_path: &Path,
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
    reviewer_id: &str,
) -> io::Result<String> {
    let payload =
        canonical_hitl_reject_signing_payload(mutation_id, target_uid, content_blake3, reviewer_id);
    sign_payload_ssh_keygen(privkey_path, CORTEX_HITL_REJECT_SSHSIG_NAMESPACE, &payload)
}

fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ssh-keygen verification timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct ScopedSigVerifyDir(PathBuf);
impl Drop for ScopedSigVerifyDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn is_valid_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_embedded_signer_id(sig_trimmed: &str) -> Option<&str> {
    if let Some(rest) = sig_trimmed.strip_prefix("sshsig:") {
        return rest.split_once(':').map(|(id, _)| id.trim()).filter(|s| !s.is_empty());
    }
    #[cfg(test)]
    for prefix in [
        TEST_RING_SIG_PREFIX,
        TEST_RING_VETO_SIG_PREFIX,
        TEST_RING_HITL_REJECT_SIG_PREFIX,
    ] {
        if let Some(rest) = sig_trimmed.strip_prefix(prefix) {
            return rest.split_once(':').map(|(id, _)| id.trim()).filter(|s| !s.is_empty());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn verify_sshsig_with_namespace(
    registry: &MaintainersRegistry,
    namespace: &str,
    payload: &str,
    raw_sig: &str,
    signer_hint: Option<&str>,
    reference_iso: &str,
    allowed_ids: Option<&BTreeSet<String>>,
    #[cfg(test)] test_ring_prefix: &str,
) -> Option<String> {
    let hint_opt = signer_hint.map(str::trim).filter(|s| !s.is_empty());
    let sig_trimmed = raw_sig.trim();
    if sig_trimmed.is_empty() {
        return None;
    }

    #[cfg(test)]
    if let Some(rest) = sig_trimmed.strip_prefix(test_ring_prefix) {
        let (sig_id, mac_hex) = rest.split_once(':')?;
        if let Some(h) = hint_opt
            && h != sig_id
        {
            return None;
        }
        if let Some(allowed) = allowed_ids
            && !allowed.contains(sig_id)
        {
            return None;
        }
        let m = registry
            .maintainers
            .iter()
            .find(|m| m.id == sig_id && m.is_active_at(reference_iso))?;
        let key_hex = m.pubkey.strip_prefix(TEST_RING_PUBKEY_PREFIX)?;
        let key = decode_hex_32(key_hex)?;
        let expected_mac = blake3::keyed_hash(&key, payload.as_bytes());
        return constant_time_eq(expected_mac.to_hex().as_bytes(), mac_hex.as_bytes())
            .then(|| m.id.clone());
    }

    let (embedded_id_opt, raw_pem) = if let Some(rest) = sig_trimmed.strip_prefix("sshsig:") {
        let (id_part, pem_part) = rest.split_once(':')?;
        (Some(id_part.trim()), pem_part.trim())
    } else {
        (None, sig_trimmed)
    };
    if let (Some(emb), Some(h)) = (embedded_id_opt, hint_opt)
        && emb != h
    {
        return None;
    }
    let normalized_pem = raw_pem.replace("\\n", "\n");
    if !normalized_pem.contains("-----BEGIN SSH SIGNATURE-----") {
        return None;
    }

    let effective_hint = embedded_id_opt.or(hint_opt);
    let candidates: Vec<(&MaintainerEntry, &str, &str)> = registry
        .maintainers
        .iter()
        .filter_map(|m| {
            if !m.is_active_at(reference_iso)
                || !is_valid_maintainer_id(&m.id)
                || effective_hint.is_some_and(|h| m.id != h)
                || allowed_ids.is_some_and(|allowed| !allowed.contains(&m.id))
            {
                return None;
            }
            let (key_type, key_blob) = parse_canonical_ssh_pubkey(&m.pubkey)?;
            Some((m, key_type, key_blob))
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }

    let tmp_dir = create_private_sshsig_tmp_dir("cx_sshsig").ok()?;
    let _guard = ScopedSigVerifyDir(tmp_dir.clone());

    let allowed_path = tmp_dir.join("allowed_signers");
    let sig_path = tmp_dir.join("adr.sig");
    let mut allowed_body = String::new();
    for (m, key_type, key_blob) in &candidates {
        allowed_body.push_str(&format!(
            "{} namespaces=\"{namespace}\" {key_type} {key_blob}\n",
            m.id
        ));
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&allowed_path)
        .and_then(|mut f| f.write_all(allowed_body.as_bytes()))
        .ok()?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&sig_path)
        .and_then(|mut f| {
            f.write_all(normalized_pem.as_bytes())?;
            f.write_all(b"\n")
        })
        .ok()?;

    for (m, _, _) in candidates {
        let Ok(mut keygen) = trusted_ssh_keygen_command() else {
            return None;
        };
        let child_res = keygen
            .args(["-Y", "verify", "-f"])
            .arg(&allowed_path)
            .args(["-I", &m.id, "-n", namespace, "-s"])
            .arg(&sig_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child_res else {
            return None;
        };
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(payload.as_bytes());
        }
        if wait_child_with_timeout(&mut child, SSH_KEYGEN_VERIFY_TIMEOUT)
            .map(|st| st.success())
            .unwrap_or(false)
        {
            return Some(m.id.clone());
        }
    }

    None
}

/// Verify `cortex_sig` over canonical `(uid, stamped_blake3)` against active (non-revoked)
/// maintainers in `registry` under `cortex-adr-v1`, returning `Some(maintainer_id)` on match.
pub fn verify_adr_signature(
    registry: &MaintainersRegistry,
    uid: &str,
    stamped_blake3: &str,
    cortex_sig: &str,
    signer_hint: Option<&str>,
    reference_iso: &str,
) -> Option<String> {
    let uid_clean = uid.trim();
    let stamp_clean = stamped_blake3.trim().to_ascii_lowercase();
    if uid_clean.is_empty() || !is_valid_64_hex(&stamp_clean) {
        return None;
    }
    let payload = canonical_adr_signing_payload(uid_clean, &stamp_clean);
    verify_sshsig_with_namespace(
        registry,
        CORTEX_SSHSIG_NAMESPACE,
        &payload,
        cortex_sig,
        signer_hint,
        reference_iso,
        None,
        #[cfg(test)]
        TEST_RING_SIG_PREFIX,
    )
}

/// Verify a domain-separated Git ADR veto signature over `(uid, stamped_blake3)` against active
/// maintainers in `registry` under `cortex-adr-veto-v1` (`ADR-0004`).
pub fn verify_adr_veto_sshsig(
    registry: &MaintainersRegistry,
    uid: &str,
    stamped_blake3: &str,
    cortex_sig: &str,
    signer_hint: Option<&str>,
    reference_iso: &str,
) -> Option<String> {
    let uid_clean = uid.trim();
    let stamp_clean = stamped_blake3.trim().to_ascii_lowercase();
    if uid_clean.is_empty() || !is_valid_64_hex(&stamp_clean) {
        return None;
    }
    let payload = canonical_adr_veto_signing_payload(uid_clean, &stamp_clean);
    verify_sshsig_with_namespace(
        registry,
        CORTEX_ADR_VETO_SSHSIG_NAMESPACE,
        &payload,
        cortex_sig,
        signer_hint,
        reference_iso,
        None,
        #[cfg(test)]
        TEST_RING_VETO_SIG_PREFIX,
    )
}

/// Verify a domain-separated SQLite HITL reject/veto signature over
/// `(mutation_id, target_uid, content_blake3, reviewer_id)` under `cortex-hitl-reject-v1` (`ADR-0004`).
pub fn verify_hitl_reject_sshsig(
    registry: &MaintainersRegistry,
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
    reviewer_id: &str,
    raw_sig: &str,
    reference_iso: &str,
) -> Option<String> {
    let mut_clean = mutation_id.trim();
    let uid_clean = target_uid.trim();
    let hash_clean = content_blake3.trim().to_ascii_lowercase();
    let rev_clean = reviewer_id.trim();
    if mut_clean.is_empty()
        || uid_clean.is_empty()
        || rev_clean.is_empty()
        || !is_valid_64_hex(&hash_clean)
    {
        return None;
    }
    let payload =
        canonical_hitl_reject_signing_payload(mut_clean, uid_clean, &hash_clean, rev_clean);
    verify_sshsig_with_namespace(
        registry,
        CORTEX_HITL_REJECT_SSHSIG_NAMESPACE,
        &payload,
        raw_sig,
        Some(rev_clean),
        reference_iso,
        None,
        #[cfg(test)]
        TEST_RING_HITL_REJECT_SIG_PREFIX,
    )
}

/// Collect legacy `cortex_sig`/`cortex_signer` + multi-sig `cortex_sigs` (capped fail-closed at
/// [`MAX_ADR_SIGNATURES`]), pre-filter unknown/revoked/scope-ineligible/duplicate `(signer, decision)`
/// entries BEFORE spawning `ssh-keygen`, verify approve signatures under `cortex-adr-v1` and veto
/// signatures under `cortex-adr-veto-v1`, and return the full [`AdrSignatureAuditResult`] (`ADR-0004`).
#[allow(clippy::too_many_arguments)]
pub fn verify_adr_signatures_against_policy(
    registry: &MaintainersRegistry,
    uid: &str,
    bound_digest: &str,
    legacy_sig: Option<&str>,
    legacy_signer: Option<&str>,
    cortex_sigs: &[AdrSignatureEntry],
    target: &DecisionScopeTarget<'_>,
    policy_lock_quorum_floor: usize,
    now_iso: &str,
) -> AdrSignatureAuditResult {
    let effective_policy =
        registry.evaluate_effective_policy(target, policy_lock_quorum_floor, now_iso);

    let legacy_sig_clean = legacy_sig.map(str::trim).filter(|s| !s.is_empty());
    let total_entries = usize::from(legacy_sig_clean.is_some()) + cortex_sigs.len();
    if total_entries > MAX_ADR_SIGNATURES {
        let excess = total_entries - MAX_ADR_SIGNATURES;
        let reason = format!(
            "SIGNATURE_LIMIT_EXCEEDED: ADR `{uid}` carries {total_entries} signature entries (max {MAX_ADR_SIGNATURES}); failing closed without spawning ssh-keygen"
        );
        return AdrSignatureAuditResult {
            verdict: GovernanceVerdict::Denied {
                missing_roles: effective_policy.required_roles.clone(),
                effective_policy,
                verified_approvers: BTreeSet::new(),
                reason: reason.clone(),
            },
            verified_approvers: BTreeSet::new(),
            verified_vetoers: BTreeSet::new(),
            rejected_entries: vec![reason],
            truncated_excess_signatures: excess,
        };
    }

    let uid_clean = uid.trim();
    let digest_clean = bound_digest.trim().to_ascii_lowercase();
    if uid_clean.is_empty() || !is_valid_64_hex(&digest_clean) {
        let reason = "INVALID_BOUND_DIGEST: missing or malformed uid / bound_digest".to_string();
        return AdrSignatureAuditResult {
            verdict: GovernanceVerdict::Denied {
                missing_roles: effective_policy.required_roles.clone(),
                effective_policy,
                verified_approvers: BTreeSet::new(),
                reason: reason.clone(),
            },
            verified_approvers: BTreeSet::new(),
            verified_vetoers: BTreeSet::new(),
            rejected_entries: vec![reason],
            truncated_excess_signatures: 0,
        };
    }

    let approve_payload = canonical_adr_signing_payload(uid_clean, &digest_clean);
    let veto_payload = canonical_adr_veto_signing_payload(uid_clean, &digest_clean);

    // `(explicit_signer_hint, raw_sig, decision, require_explicit_signer)`
    let mut candidates: Vec<(Option<&str>, &str, SignatureDecision, bool)> =
        Vec::with_capacity(total_entries);
    if let Some(sig) = legacy_sig_clean {
        let hint = legacy_signer.map(str::trim).filter(|s| !s.is_empty());
        candidates.push((hint, sig, SignatureDecision::Approve, false));
    }
    for entry in cortex_sigs {
        let hint = Some(entry.signer.trim()).filter(|s| !s.is_empty());
        candidates.push((hint, entry.sig.trim(), entry.decision, true));
    }

    let mut verified_approvers = BTreeSet::new();
    let mut verified_vetoers = BTreeSet::new();
    let mut rejected_entries = Vec::new();
    let mut attempted: HashSet<(String, SignatureDecision)> = HashSet::new();

    for (hint_opt, sig_str, decision, require_explicit_signer) in candidates {
        if sig_str.is_empty() {
            rejected_entries.push("empty signature payload".to_string());
            continue;
        }
        if require_explicit_signer && hint_opt.is_none() {
            rejected_entries.push("cortex_sigs entry missing required `signer`".to_string());
            continue;
        }

        let embedded_opt = extract_embedded_signer_id(sig_str);
        if let (Some(h), Some(emb)) = (hint_opt, embedded_opt)
            && h != emb
        {
            rejected_entries.push(format!(
                "signer mismatch (`{h}` != embedded `{emb}`) for `{}`",
                decision.as_str()
            ));
            continue;
        }
        let known_signer = hint_opt.or(embedded_opt);

        if let Some(signer_id) = known_signer {
            let Some(maint) = registry.maintainers.iter().find(|m| m.id == signer_id) else {
                rejected_entries.push(format!("unknown signer `{signer_id}`"));
                continue;
            };
            if !maint.is_active_at(now_iso) {
                rejected_entries.push(format!("revoked signer `{signer_id}` at `{now_iso}`"));
                continue;
            }
            let eligible = match decision {
                SignatureDecision::Approve => {
                    effective_policy.eligible_maintainer_ids.contains(signer_id)
                }
                SignatureDecision::Veto => effective_policy.eligible_vetoer_ids.contains(signer_id),
            };
            if !eligible {
                rejected_entries.push(format!(
                    "ineligible signer `{signer_id}` for `{}` on target scope",
                    decision.as_str()
                ));
                continue;
            }
            if !attempted.insert((signer_id.to_string(), decision)) {
                rejected_entries.push(format!(
                    "duplicate signature entry for (`{signer_id}`, `{}`)",
                    decision.as_str()
                ));
                continue;
            }
        }

        let allowed_set: BTreeSet<String> = match decision {
            SignatureDecision::Approve => effective_policy
                .eligible_maintainer_ids
                .iter()
                .filter(|id| {
                    known_signer.is_some()
                        || !attempted.contains(&((*id).clone(), SignatureDecision::Approve))
                })
                .cloned()
                .collect(),
            SignatureDecision::Veto => effective_policy.eligible_vetoer_ids.clone(),
        };
        if allowed_set.is_empty() {
            rejected_entries.push(format!(
                "no eligible maintainers for `{}` verification",
                decision.as_str()
            ));
            continue;
        }

        let verified_opt = match decision {
            SignatureDecision::Approve => verify_sshsig_with_namespace(
                registry,
                CORTEX_SSHSIG_NAMESPACE,
                &approve_payload,
                sig_str,
                known_signer,
                now_iso,
                Some(&allowed_set),
                #[cfg(test)]
                TEST_RING_SIG_PREFIX,
            ),
            SignatureDecision::Veto => verify_sshsig_with_namespace(
                registry,
                CORTEX_ADR_VETO_SSHSIG_NAMESPACE,
                &veto_payload,
                sig_str,
                known_signer,
                now_iso,
                Some(&allowed_set),
                #[cfg(test)]
                TEST_RING_VETO_SIG_PREFIX,
            ),
        };

        if let Some(verified_id) = verified_opt {
            attempted.insert((verified_id.clone(), decision));
            match decision {
                SignatureDecision::Approve => {
                    verified_approvers.insert(verified_id);
                }
                SignatureDecision::Veto => {
                    verified_vetoers.insert(verified_id);
                }
            }
        } else {
            rejected_entries.push(format!(
                "invalid `{}` signature{}",
                decision.as_str(),
                known_signer
                    .map(|s| format!(" for `{s}`"))
                    .unwrap_or_default()
            ));
        }
    }

    let approvers_vec: Vec<String> = verified_approvers.iter().cloned().collect();
    let vetoers_vec: Vec<String> = verified_vetoers.iter().cloned().collect();
    let verdict = registry.evaluate_decision_signatures(
        target,
        policy_lock_quorum_floor,
        now_iso,
        &approvers_vec,
        &vetoers_vec,
    );

    AdrSignatureAuditResult {
        verdict,
        verified_approvers,
        verified_vetoers,
        rejected_entries,
        truncated_excess_signatures: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gen_ephemeral_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
        let priv_path = dir.join(name);
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "alice@example.com", "-f"])
            .arg(&priv_path)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success(), "ssh-keygen failed");
        let pub_raw = fs::read_to_string(priv_path.with_extension("pub")).expect("read .pub");
        (priv_path, pub_raw.trim().to_string())
    }

    #[test]
    fn parses_maintainers_toml_and_enforces_signature_and_revocation() {
        let k_alice = [0x11u8; 32];
        let k_bob = [0x22u8; 32];
        let toml = format!(
            "# Team maintainers\nversion = \"1\"\n\n\
             [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"lead\"\npubkey = \"{}\"\n\n\
             [[maintainers]]\nid = \"bob\"\nname = \"Bob\"\nrole = \"maintainer\"\npubkey = \"{}\"\nrevoked_after = \"2026-05-01\"\n",
            format_test_ring_pubkey(&k_alice),
            format_test_ring_pubkey(&k_bob),
        );
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse maintainers.toml");
        assert_eq!(reg.maintainers.len(), 2);

        let stamp = blake3::hash(b"Enforce mTLS").to_hex().to_string();
        let sig_alice = sign_adr_test_ring("alice", &k_alice, "ADR-010", &stamp);
        assert_eq!(
            verify_adr_signature(&reg, "ADR-010", &stamp, &sig_alice, None, "2026-11-18T00:00:00Z"),
            Some("alice".to_string())
        );
        assert_eq!(
            verify_adr_signature(&reg, "ADR-999", &stamp, &sig_alice, None, "2026-11-18T00:00:00Z"),
            None
        );
        let sig_bob = sign_adr_test_ring("bob", &k_bob, "ADR-010", &stamp);
        assert_eq!(
            verify_adr_signature(&reg, "ADR-010", &stamp, &sig_bob, None, "2026-06-01T00:00:00Z"),
            None
        );
    }

    #[test]
    fn rejects_allowed_signers_injection_and_verifies_real_ed25519_with_comment_stripped() {
        let tmp = std::env::temp_dir().join(format!("cx_maint_31_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        let (priv_path, pub_with_comment) = gen_ephemeral_ed25519(&tmp, "id_ed25519");

        // Canonical parser strips trailing comment cleanly.
        let (kt, kb) = parse_canonical_ssh_pubkey(&pub_with_comment).expect("valid ed25519");
        assert_eq!(kt, "ssh-ed25519");
        assert!(!kb.contains(' '));

        // Reject newline, CR, NUL, tab, option-prefix, unsupported alg, invalid base64, oversized blob.
        let oversized = format!("ssh-ed25519 {}", "A".repeat(MAX_SSH_PUBKEY_BLOB_LEN + 4));
        for bad in [
            format!("{kt} {kb}\nattacker namespaces=\"cortex-adr-v1\" {kt} {kb}"),
            format!("{kt} {kb}\rattacker"),
            format!("{kt} {kb}\0evil"),
            format!("{kt}\t{kb}"),
            format!("cert-authority {kt} {kb}"),
            format!("namespaces=\"*\" {kt} {kb}"),
            format!("ssh-rsa {kb}"),
            format!("ecdsa-sha2-evil {kb}"),
            "ssh-ed25519 not!valid*base64".to_string(),
            "ssh-ed25519 AAAA===bad".to_string(),
            "ssh-ed25519".to_string(),
            oversized,
        ] {
            assert!(
                parse_canonical_ssh_pubkey(&bad).is_none(),
                "must reject malformed/injected pubkey: `{bad:?}`"
            );
            let escaped = bad.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
            let toml = format!("[[maintainers]]\nid = \"mallory\"\npubkey = \"{escaped}\"\n");
            assert!(
                MaintainersRegistry::from_toml_str(&toml).is_err(),
                "from_toml_str must reject `{bad:?}`"
            );
        }

        // Valid real Ed25519 key with comment parses canonically (comment stripped) & verifies SSHSIG.
        let toml = format!("[[maintainers]]\nid = \"alice\"\npubkey = \"{pub_with_comment}\"\n");
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("valid registry");
        assert_eq!(reg.maintainers[0].pubkey, format!("{kt} {kb}"));

        let stamp = blake3::hash(b"Real Ed25519 ADR").to_hex().to_string();
        let sig = sign_adr_ssh_keygen(&priv_path, "ADR-031", &stamp).expect("ssh-keygen sign");
        assert_eq!(
            verify_adr_signature(&reg, "ADR-031", &stamp, &sig, Some("alice"), "2026-11-23T00:00:00Z"),
            Some("alice".to_string())
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn find_ancestor_maintainers_loads_strictly_from_git_root_only() {
        let tmp = std::env::temp_dir().join(format!("cx_maint_24_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let repo = tmp.join("repo");
        fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
        fs::create_dir_all(repo.join("docs/_genesis")).expect("mkdir nested _genesis");
        fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");

        let k_root = [0x11u8; 32];
        let k_nested = [0x99u8; 32];
        fs::write(
            repo.join("docs/_genesis/maintainers.toml"),
            format!("[[maintainers]]\nid = \"evil-nested\"\npubkey = \"{}\"\n", format_test_ring_pubkey(&k_nested)),
        )
        .expect("write nested");
        let md_path = repo.join("docs/adr/001.md");
        fs::write(&md_path, "# ADR\n").expect("write md");

        // Without root _genesis/maintainers.toml, nested docs/_genesis/maintainers.toml MUST be ignored!
        assert!(
            find_ancestor_maintainers_nofollow(&md_path)
                .expect("lookup without root")
                .is_none()
        );

        // With root _genesis/maintainers.toml, strictly root is returned (never nested).
        fs::create_dir_all(repo.join("_genesis")).expect("mkdir root _genesis");
        fs::write(
            repo.join("_genesis/maintainers.toml"),
            format!("[[maintainers]]\nid = \"root-lead\"\npubkey = \"{}\"\n", format_test_ring_pubkey(&k_root)),
        )
        .expect("write root");
        let reg = find_ancestor_maintainers_nofollow(&md_path)
            .expect("lookup with root")
            .expect("root registry");
        assert_eq!(reg.maintainers.len(), 1);
        assert_eq!(reg.maintainers[0].id, "root-lead");

        // Outside any Git repository, return Ok(None).
        let non_git = tmp.join("non_git");
        fs::create_dir_all(non_git.join("_genesis")).expect("mkdir non_git _genesis");
        fs::create_dir_all(non_git.join("docs")).expect("mkdir non_git docs");
        fs::write(
            non_git.join("_genesis/maintainers.toml"),
            format!("[[maintainers]]\nid = \"stray\"\npubkey = \"{}\"\n", format_test_ring_pubkey(&k_nested)),
        )
        .expect("write stray");
        assert!(
            find_ancestor_maintainers_nofollow(&non_git.join("docs/001.md"))
                .expect("non-git lookup")
                .is_none()
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn effective_quorum_fails_closed_when_every_maintainer_is_revoked() {
        let base = "[[maintainers]]\nid = \"alice\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"\n";
        let all_revoked = MaintainersRegistry::from_toml_str(&format!(
            "{base}revoked_after = \"2025-01-01\"\n"
        ))
        .expect("parse revoked");
        let now = "2026-11-19T12:00:00Z";
        assert_eq!(all_revoked.active_count(now), 0);
        assert_eq!(all_revoked.effective_quorum(true, now), UNSATISFIABLE_QUORUM);
        assert_eq!(all_revoked.effective_quorum(false, now), UNSATISFIABLE_QUORUM);
        let explicit = MaintainersRegistry::from_toml_str(&format!(
            "quorum_one_way_door = 1\nquorum_two_way_door = 1\n{base}revoked_after = \"2025-01-01\"\n"
        ))
        .expect("parse explicit");
        assert_eq!(explicit.effective_quorum(true, now), UNSATISFIABLE_QUORUM);
        // Positive: one active maintainer keeps the configured 1-of-N quorum.
        let active = MaintainersRegistry::from_toml_str(base).expect("parse active");
        assert_eq!(active.active_count(now), 1);
        assert_eq!(active.effective_quorum(true, now), 1);
        assert_eq!(active.effective_quorum(false, now), 1);
    }

    #[test]
    fn trusted_ssh_keygen_ignores_path_and_rejects_untrusted_binaries() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("cx_trusted_kg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        let fake = tmp.join("ssh-keygen");
        fs::write(&fake, "#!/bin/sh\nexit 0\n").expect("write fake");
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).expect("chmod");
        let fake_str = fake.to_string_lossy().into_owned();
        // Negative: user-owned shadow binaries, relative names, and symlinks are rejected.
        assert!(validate_trusted_system_binary(&fake).is_err());
        assert!(resolve_trusted_ssh_keygen_in(&[fake_str.as_str()]).is_err());
        assert!(resolve_trusted_ssh_keygen_in(&["ssh-keygen"]).is_err());
        let link = tmp.join("ssh-keygen-link");
        std::os::unix::fs::symlink("/usr/bin/ssh-keygen", &link).expect("symlink");
        assert!(validate_trusted_system_binary(&link).is_err());
        // Positive: the allowlisted system binary resolves to an absolute path, never via PATH.
        if let Ok(p) = resolve_trusted_ssh_keygen_in(TRUSTED_SSH_KEYGEN_PATHS) {
            assert!(p.is_absolute());
            assert!(TRUSTED_SSH_KEYGEN_PATHS.contains(&p.to_string_lossy().as_ref()));
            let cmd = trusted_ssh_keygen_command().expect("trusted command");
            assert_eq!(Path::new(cmd.get_program()), p.as_path());
        }
        // Scratch dirs are exclusive 0700 CSPRNG-named directories.
        let d1 = create_private_sshsig_tmp_dir("cx_t_sshsig").expect("dir1");
        let d2 = create_private_sshsig_tmp_dir("cx_t_sshsig").expect("dir2");
        assert_ne!(d1, d2);
        let mode = fs::symlink_metadata(&d1).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let _ = fs::remove_dir_all(&d1);
        let _ = fs::remove_dir_all(&d2);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_rbac_scopes_and_approval_policies_and_fails_closed_on_malformed_toml() {
        let k_sec = [0x11u8; 32];
        let k_ui = [0x22u8; 32];
        let valid = format!(
            "version = \"1\"\n\
             quorum_two_way_door = 1\n\
             quorum_one_way_door = 2\n\n\
             [[maintainers]]\n\
             id = \"alice-sec\"\n\
             name = \"Alice\"\n\
             role = \"security\"\n\
             pubkey = \"{}\"\n\
             scopes = [\n\
               \"crates/auth/**\", # auth boundary\n\
               \"infra/**\",\n\
             ]\n\n\
             [[maintainers]]\n\
             id = \"bob-ui\"\n\
             name = \"Bob\"\n\
             role = \"frontend\"\n\
             pubkey = \"{}\"\n\
             scopes = [\"crates/ui/**\", \"docs/c#/**\"] # comment after array\n\n\
             [[approval_policies]]\n\
             name = \"auth-boundary\"\n\
             path_globs = [\"crates/auth/**\", \"infra/**\"]\n\
             risk_tags = [\n\
               \"security\",\n\
               \"one_way_door\",\n\
             ]\n\
             min_quorum = 2\n\
             required_roles = [\"security\"]\n\
             veto_roles = [\"security\", \"architect\"]\n",
            format_test_ring_pubkey(&k_sec),
            format_test_ring_pubkey(&k_ui),
        );
        let reg = MaintainersRegistry::from_toml_str(&valid).expect("parse RBAC toml");
        assert_eq!(reg.maintainers.len(), 2);
        assert_eq!(reg.maintainers[0].scopes, vec!["crates/auth/**", "infra/**"]);
        assert_eq!(reg.maintainers[1].scopes, vec!["crates/ui/**", "docs/c#/**"]);
        assert_eq!(reg.approval_policies.len(), 1);
        assert_eq!(reg.approval_policies[0].name, "auth-boundary");
        assert_eq!(reg.approval_policies[0].min_quorum, Some(2));
        assert_eq!(reg.approval_policies[0].required_roles, vec!["security"]);
        assert_eq!(reg.approval_policies[0].veto_roles, vec!["security", "architect"]);

        let base_m = format!(
            "[[maintainers]]\nid = \"alice\"\npubkey = \"{}\"\n",
            format_test_ring_pubkey(&k_sec)
        );
        // Unknown top-level `quorum` gives remediation hint.
        let err_q = MaintainersRegistry::from_toml_str(&format!("quorum = 2\n{base_m}"))
            .expect_err("must reject unknown top-level `quorum`");
        assert!(err_q.contains("quorum_two_way_door"), "{err_q}");

        // Fail-closed matrix: typo key, unknown table, unknown maintainer/policy keys, empty scopes,
        // blank item, `..` traversal, NUL byte, duplicate policy name, min_quorum = 0, >64 items/policies.
        let too_many_items = (0..=MAX_POLICY_LIST_ITEMS)
            .map(|i| format!("\"crates/m{i}/**\""))
            .collect::<Vec<_>>()
            .join(", ");
        let mut too_many_policies = base_m.clone();
        for i in 0..=MAX_APPROVAL_POLICIES {
            too_many_policies.push_str(&format!("[[approval_policies]]\nname = \"pol-{i}\"\n"));
        }

        for (label, bad) in [
            ("typo top-level", format!("quorun_one_way_door = 2\n{base_m}")),
            ("unknown table", format!("{base_m}[[policies]]\nname = \"x\"\n")),
            ("unknown maintainer key", format!("{base_m}extra = \"nope\"\n")),
            ("explicit empty scopes", format!("{base_m}scopes = []\n")),
            ("blank scope item", format!("{base_m}scopes = [\"  \"]\n")),
            ("traversal scope", format!("{base_m}scopes = [\"crates/../secret/**\"]\n")),
            ("nul in scope", format!("{base_m}scopes = [\"crates/a\0b/**\"]\n")),
            ("too many scopes", format!("{base_m}scopes = [{too_many_items}]\n")),
            (
                "unknown policy key",
                format!("{base_m}[[approval_policies]]\nname = \"p\"\nfoo = \"bar\"\n"),
            ),
            (
                "duplicate policy name",
                format!("{base_m}[[approval_policies]]\nname = \"dup\"\n[[approval_policies]]\nname = \"dup\"\n"),
            ),
            (
                "min_quorum = 0",
                format!("{base_m}[[approval_policies]]\nname = \"zero\"\nmin_quorum = 0\n"),
            ),
            (
                "traversal policy path_globs",
                format!("{base_m}[[approval_policies]]\nname = \"t\"\npath_globs = [\"../etc/**\"]\n"),
            ),
            (
                "blank risk_tag",
                format!("{base_m}[[approval_policies]]\nname = \"b\"\nrisk_tags = [\"\"]\n"),
            ),
            ("too many policies", too_many_policies),
        ] {
            assert!(
                MaintainersRegistry::from_toml_str(&bad).is_err(),
                "must reject {label}"
            );
        }
    }

    #[test]
    fn globs_overlap_is_symmetric_and_scope_containment_is_asymmetric() {
        for (a, b, expected) in [
            ("crates/auth/**", "**", true),
            ("crates/auth/**", "crates/**", true),
            ("crates/auth/**", "crates/auth/jwt.rs", true),
            ("crates/auth/*.rs", "crates/*/jwt.rs", true),
            ("crates/auth/*.rs", "crates/auth/*.ts", false),
            ("crates/auth/**", "crates/ui/**", false),
            ("**/migrations/**", "services/pay/migrations/001.sql", true),
        ] {
            assert_eq!(globs_overlap(a, b), expected, "globs_overlap({a}, {b})");
            assert_eq!(globs_overlap(b, a), expected, "symmetry globs_overlap({b}, {a})");
        }

        let auth_scope = vec!["crates/auth/**".to_string()];
        let global_omitted: Vec<String> = Vec::new();
        let global_star = vec!["**".to_string()];

        assert!(maintainer_scope_covers_target(&auth_scope, &["crates/auth/jwt.rs".into()]));
        assert!(maintainer_scope_covers_target(&auth_scope, &["crates/auth/oauth/**".into()]));
        assert!(!maintainer_scope_covers_target(&auth_scope, &["crates/**".into()]));
        assert!(!maintainer_scope_covers_target(&auth_scope, &["**".into()]));
        assert!(!maintainer_scope_covers_target(&auth_scope, &[]));
        assert!(!maintainer_scope_covers_target(
            &auth_scope,
            &["crates/auth/jwt.rs".into(), "crates/ui/btn.tsx".into()],
        ));
        assert!(!maintainer_scope_covers_target(
            &global_omitted,
            &["crates/auth/../secrets.rs".into()],
        ));
        assert!(maintainer_scope_covers_target(&global_omitted, &[]));
        assert!(maintainer_scope_covers_target(&global_star, &["crates/auth/**".into()]));
    }

    #[test]
    fn policy_evaluator_enforces_scopes_roles_veto_precedence_and_conditional_risk_tags_digest() {
        let stamp = blake3::hash(b"ADR-0004 body").to_hex().to_string();
        let base_meta = AdrSignedMetadata {
            title: "RBAC Policy",
            node_type: "DECISION",
            reversibility: "one_way_door",
            sensitivity: "public",
            path_globs: &[],
            risk_tags: &[],
            supersedes: &[],
        };
        let d_empty = adr_frontmatter_bound_digest(&stamp, &base_meta);
        let blank_tags = vec![" ".to_string(), "".to_string()];
        assert_eq!(
            adr_frontmatter_bound_digest(&stamp, &AdrSignedMetadata { risk_tags: &blank_tags, ..base_meta }),
            d_empty,
            "empty/whitespace risk_tags must preserve bit-for-bit v2 digest"
        );
        let sec_tags = vec!["security".to_string()];
        let d_sec = adr_frontmatter_bound_digest(
            &stamp,
            &AdrSignedMetadata { risk_tags: &sec_tags, ..base_meta },
        );
        assert_ne!(d_sec, d_empty);

        let k_sec = [0x11u8; 32];
        let k_arch = [0x22u8; 32];
        let k_ui = [0x33u8; 32];
        let k_rev = [0x44u8; 32];
        let toml = format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
             [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{}\"\nscopes = [\"crates/auth/**\"]\n\
             [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{}\"\n\
             [[maintainers]]\nid = \"carol-ui\"\nrole = \"frontend\"\npubkey = \"{}\"\nscopes = [\"crates/ui/**\"]\n\
             [[maintainers]]\nid = \"dave-old\"\nrole = \"security\"\npubkey = \"{}\"\nrevoked_after = \"2025-01-01\"\n\
             [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nrisk_tags = [\"security\", \"one_way_door\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\", \"architect\"]\n",
            format_test_ring_pubkey(&k_sec),
            format_test_ring_pubkey(&k_arch),
            format_test_ring_pubkey(&k_ui),
            format_test_ring_pubkey(&k_rev),
        );
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse reg");
        let now = "2026-11-26T12:00:00Z";

        // 1. Auth-scoped OWD target: alice-sec (security, auth scope) + bob-arch (global) pass.
        let auth_paths = vec!["crates/auth/jwt.rs".to_string()];
        let auth_target = DecisionScopeTarget {
            path_globs: &auth_paths,
            risk_tags: &sec_tags,
            is_high_risk: true,
            is_constitutional: false,
        };
        let eff = reg.evaluate_effective_policy(&auth_target, 1, now);
        assert_eq!(eff.effective_min_quorum, 2);
        assert!(eff.required_roles.contains("security"));
        assert!(eff.eligible_maintainer_ids.contains("alice-sec"));
        assert!(eff.eligible_maintainer_ids.contains("bob-arch"));
        assert!(!eff.eligible_maintainer_ids.contains("carol-ui"));
        assert!(!eff.eligible_maintainer_ids.contains("dave-old"));

        // Carol (UI scope) cannot satisfy auth quorum; duplicate alice-sec cannot satisfy quorum 2.
        let v_dup = reg.evaluate_decision_signatures(
            &auth_target,
            1,
            now,
            &["alice-sec".into(), "alice-sec".into(), "carol-ui".into()],
            &[],
        );
        assert!(!v_dup.is_approved());

        // Alice + Bob satisfy quorum 2 + required security role!
        let v_ok = reg.evaluate_decision_signatures(
            &auth_target,
            1,
            now,
            &["alice-sec".into(), "bob-arch".into()],
            &[],
        );
        assert!(v_ok.is_approved());

        // Monotonic policy.lock.json floor = 3 overrides policy min_quorum = 2 -> unsatisfiable!
        let v_floor = reg.evaluate_decision_signatures(
            &auth_target,
            3,
            now,
            &["alice-sec".into(), "bob-arch".into()],
            &[],
        );
        assert!(!v_floor.is_approved());
        assert!(v_floor.reason().unwrap_or("").contains("UNSATISFIABLE_QUORUM"));

        // Deny-overrides-allow: Bob (architect in veto_roles) vetoing overrides 2 approvals!
        let v_veto = reg.evaluate_decision_signatures(
            &auth_target,
            1,
            now,
            &["alice-sec".into(), "bob-arch".into()],
            &["bob-arch".into()],
        );
        assert!(v_veto.is_vetoed());

        // Anti-bypass: unscoped target (empty path_globs) matches auth-gate policy AND excludes
        // scoped alice-sec -> missing global security role -> fails closed!
        let unscoped_target = DecisionScopeTarget {
            path_globs: &[],
            risk_tags: &sec_tags,
            is_high_risk: true,
            is_constitutional: false,
        };
        let eff_unscoped = reg.evaluate_effective_policy(&unscoped_target, 1, now);
        assert!(eff_unscoped.matched_policy_names.contains(&"auth-gate".to_string()));
        assert!(!eff_unscoped.eligible_maintainer_ids.contains("alice-sec"));
        assert!(eff_unscoped.unsatisfiable_reason.as_deref().unwrap_or("").contains("UNSATISFIABLE_QUORUM"));

        // Full signature audit: approve + co-sign passes, veto overrides, >64 sigs fails closed.
        let sig_a = sign_adr_test_ring("alice-sec", &k_sec, "ADR-400", &d_sec);
        let sig_b = sign_adr_test_ring("bob-arch", &k_arch, "ADR-400", &d_sec);
        let veto_b = sign_adr_veto_test_ring("bob-arch", &k_arch, "ADR-400", &d_sec);
        let audit_ok = verify_adr_signatures_against_policy(
            &reg,
            "ADR-400",
            &d_sec,
            Some(&sig_a),
            Some("alice-sec"),
            &[AdrSignatureEntry {
                signer: "bob-arch".into(),
                sig: sig_b.clone(),
                decision: SignatureDecision::Approve,
                signed_at: None,
                reason: None,
            }],
            &auth_target,
            1,
            now,
        );
        assert!(audit_ok.verdict.is_approved(), "{audit_ok:?}");

        let audit_veto = verify_adr_signatures_against_policy(
            &reg,
            "ADR-400",
            &d_sec,
            Some(&sig_a),
            Some("alice-sec"),
            &[
                AdrSignatureEntry {
                    signer: "bob-arch".into(),
                    sig: sig_b,
                    decision: SignatureDecision::Approve,
                    signed_at: None,
                    reason: None,
                },
                AdrSignatureEntry {
                    signer: "bob-arch".into(),
                    sig: veto_b,
                    decision: SignatureDecision::Veto,
                    signed_at: None,
                    reason: Some("Missing threat model".into()),
                },
            ],
            &auth_target,
            1,
            now,
        );
        assert!(audit_veto.verdict.is_vetoed(), "{audit_veto:?}");

        // Exceeding MAX_ADR_SIGNATURES fails closed immediately.
        let spam: Vec<AdrSignatureEntry> = (0..=MAX_ADR_SIGNATURES)
            .map(|i| AdrSignatureEntry {
                signer: format!("spam-{i}"),
                sig: "fake".into(),
                decision: SignatureDecision::Approve,
                signed_at: None,
                reason: None,
            })
            .collect();
        let audit_spam = verify_adr_signatures_against_policy(
            &reg,
            "ADR-400",
            &d_sec,
            None,
            None,
            &spam,
            &auth_target,
            1,
            now,
        );
        assert!(!audit_spam.verdict.is_approved());
        assert_eq!(audit_spam.truncated_excess_signatures, 1);
    }

    #[test]
    fn domain_separated_ed25519_veto_and_hitl_reject_signatures_cannot_cross_replay() {
        let tmp = std::env::temp_dir().join(format!("cx_maint_veto_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        let (priv_path, pub_key) = gen_ephemeral_ed25519(&tmp, "sec_ed25519");
        let toml = format!("[[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{pub_key}\"\n");
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse");

        let digest = blake3::hash(b"ADR-0004 real ed25519 test").to_hex().to_string();
        let now = "2026-11-26T12:00:00Z";

        let approve_sig = sign_adr_ssh_keygen(&priv_path, "ADR-0004", &digest).expect("sign approve");
        let veto_sig = sign_adr_veto_sshsig(&priv_path, "ADR-0004", &digest).expect("sign veto");
        let reject_sig =
            sign_hitl_reject_sshsig(&priv_path, "MUT-9", "ADR-0004", &digest, "alice-sec")
                .expect("sign hitl reject");

        assert_eq!(
            verify_adr_signature(&reg, "ADR-0004", &digest, &approve_sig, Some("alice-sec"), now),
            Some("alice-sec".to_string())
        );
        assert_eq!(
            verify_adr_veto_sshsig(&reg, "ADR-0004", &digest, &veto_sig, Some("alice-sec"), now),
            Some("alice-sec".to_string())
        );
        assert_eq!(
            verify_hitl_reject_sshsig(&reg, "MUT-9", "ADR-0004", &digest, "alice-sec", &reject_sig, now),
            Some("alice-sec".to_string())
        );

        // Strict domain separation: approve CANNOT replay as veto, veto CANNOT replay as approve,
        // and HITL reject fails if mutation_id/uid/digest/reviewer changes.
        assert_eq!(
            verify_adr_veto_sshsig(&reg, "ADR-0004", &digest, &approve_sig, Some("alice-sec"), now),
            None
        );
        assert_eq!(
            verify_adr_signature(&reg, "ADR-0004", &digest, &veto_sig, Some("alice-sec"), now),
            None
        );
        assert_eq!(
            verify_hitl_reject_sshsig(&reg, "MUT-OTHER", "ADR-0004", &digest, "alice-sec", &reject_sig, now),
            None
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
