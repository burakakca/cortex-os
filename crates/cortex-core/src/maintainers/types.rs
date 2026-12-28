//! Maintainer registry domain types, constants, trusted system binary checks, and SSH pubkey validators.

#![forbid(unsafe_code)]

#[cfg(any(test, feature = "test-support"))]
use super::policy::is_global_scope_list;
use super::policy::normalize_glob_segments;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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
pub(crate) const SSH_KEYGEN_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounded signing timeout for interactive `ssh-keygen -Y sign` invocations (allowing passphrase / hardware-key touch).
pub(crate) const SSH_KEYGEN_SIGN_TIMEOUT: Duration = Duration::from_secs(60);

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

/// Domain-separated OpenSSH `SSHSIG` namespace for `RulePackManifest` v1.1 signatures (`ADR-0025`).
pub const RULE_PACK_V1_1_SSHSIG_NAMESPACE: &str = "cortex-rule-pack-v1.1";

/// Domain-separated OpenSSH `SSHSIG` namespace for Git ADR lifecycle ledger entries (`ADR-20261222-9807F7`).
pub const CORTEX_ADR_LIFECYCLE_SSHSIG_NAMESPACE: &str = "cortex-adr-lifecycle-v1";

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

/// Hermetic deterministic keyed-BLAKE3 RulePack v1.1 signature prefix (`test-blake3-rule-pack-v1.1-sig:<id>:<64-hex>`).
#[cfg(test)]
pub const TEST_RING_RULE_PACK_V1_1_SIG_PREFIX: &str = "test-blake3-rule-pack-v1.1-sig:";

/// Hermetic deterministic keyed-BLAKE3 ADR lifecycle ledger signature prefix (`test-blake3-lifecycle-sig-v1:<id>:<64-hex>`).
#[cfg(test)]
pub const TEST_RING_LIFECYCLE_SIG_PREFIX: &str = "test-blake3-lifecycle-sig-v1:";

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
    #[cfg(any(test, feature = "test-support"))]
    pub fn is_global_scope(&self) -> bool {
        is_global_scope_list(&self.scopes)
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

/// Full cryptographic audit result returned by [`crate::maintainers::verify_adr_signatures_against_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrSignatureAuditResult {
    pub verdict: GovernanceVerdict,
    pub verified_approvers: BTreeSet<String>,
    pub verified_vetoers: BTreeSet<String>,
    pub rejected_entries: Vec<String>,
    pub truncated_excess_signatures: usize,
}

pub(crate) fn validate_scope_or_path_glob(raw: &str, field_name: &str) -> Result<String, String> {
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

pub(crate) fn validate_non_blank_token(raw: &str, field_name: &str) -> Result<String, String> {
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

pub(crate) fn is_valid_maintainer_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
}

pub(crate) fn has_forbidden_key_chars(pk: &str) -> bool {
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

pub(crate) fn is_valid_pubkey(pk: &str) -> bool {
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
