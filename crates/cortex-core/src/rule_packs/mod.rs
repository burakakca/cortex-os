//! Acceptance-tested, cryptographically signed Rule, ADR & Critic Cartridges (`RulePackManifest`
//! v1.0 / v1.1, multi-pack lifecycle receipts, `_cortex/adr.lock` sync, and curated offline
//! `--builtin` starter packs, `ADR-0004`, `ADR-0025`).

#![forbid(unsafe_code)]

pub mod builtins;
mod install;
mod install_fs;
mod parser;
mod receipts;
mod signing;
mod uninstall;
mod verify;

#[cfg(test)]
mod tests;

pub use builtins::{
    BuiltinRulePackSummary, builtin_rule_pack_summaries, get_builtin_rule_pack,
    is_valid_builtin_pack_slug,
};
pub use install::{
    RulePackInstallOptions, install_rule_pack_provisional_with_options,
    install_rule_pack_v1_1_nofollow,
};
pub use parser::{load_rule_pack_nofollow, parse_rule_pack_manifest_str};
pub use receipts::{list_installed_pack_receipts_nofollow, pack_receipt_path};
#[cfg(test)]
pub use signing::sign_rule_pack_test_ring;
pub use signing::{
    canonical_pack_digest, canonical_pack_signing_payload, sign_rule_pack_ssh_keygen,
};
pub use uninstall::{
    PackUninstallReport, collect_pack_on_disk_rule_ids_nofollow, uninstall_rule_pack_nofollow,
};
pub use verify::{
    verify_rule_pack, verify_rule_pack_str_with_policy, verify_rule_pack_with_policy,
};

use crate::adr_registry::AdrLintReport;
use crate::critic::CortexPack;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Component, Path};

/// Maximum serialized byte size (`512 KiB`) of a `RulePackManifest` file.
pub const MAX_RULE_PACK_BYTES: usize = 512 * 1024;

/// Maximum serialized byte size (`256 KiB`) of a persisted pack install receipt.
pub const MAX_PACK_RECEIPT_BYTES: usize = 256 * 1024;

/// Legacy v1.0 `RulePackManifest` schema version (`ADR-0004`).
pub const RULE_PACK_SCHEMA_VERSION_V1: &str = "1.0";

/// Current v1.1 `RulePackManifest` schema version (`ADR-0025`).
pub const RULE_PACK_SCHEMA_VERSION: &str = "1.1";

/// Receipt `source_kind` value for externally supplied pack manifests.
pub const RULE_PACK_SOURCE_EXTERNAL: &str = "external";

/// Receipt `source_kind` value for curated built-in starter bundles.
pub const RULE_PACK_SOURCE_BUILTIN: &str = "builtin";

/// Reserved `_cortex/adr.lock` `source` prefix for pack-installed quarantined ADRs (`ADR-0025` §2.3).
pub const PACK_ADR_SOURCE_PREFIX: &str = "pack:";

/// Maximum number of metadata tags in a v1.1 `RulePackManifest`.
pub const MAX_RULE_PACK_TAGS: usize = 32;

/// Maximum UTF-8 byte length of a single `RulePackManifest` tag.
pub const MAX_RULE_PACK_TAG_LEN: usize = 64;

/// Maximum UTF-8 byte length of `RulePackManifest::version`.
pub const MAX_RULE_PACK_VERSION_LEN: usize = 64;

/// Maximum number of AST rules bundled in a single `RulePackManifest`.
pub const MAX_RULE_PACK_RULES: usize = 64;

/// Maximum number of ADRs bundled in a single `RulePackManifest`.
pub const MAX_RULE_PACK_ADRS: usize = 64;

/// Maximum number of `.cortex-pack` critic cartridges bundled in a v1.1 `RulePackManifest`.
pub const MAX_RULE_PACK_CRITIC_PACKS: usize = 16;

/// Omitted `schema_version` defaults to `"1.0"` for N-1 compatibility with v1.0 manifests.
fn default_pack_schema_version() -> String {
    RULE_PACK_SCHEMA_VERSION_V1.to_string()
}

fn default_receipt_source_kind() -> String {
    RULE_PACK_SOURCE_EXTERNAL.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackAstFixture {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackAstRule {
    pub id: String,
    pub language: String,
    pub yaml: String,
    #[serde(default)]
    pub must_catch: Vec<PackAstFixture>,
    #[serde(default)]
    pub must_pass: Vec<PackAstFixture>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackAdrEntry {
    pub uid: String,
    pub filename: String,
    pub markdown: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePackManifest {
    #[serde(default = "default_pack_schema_version")]
    pub schema_version: String,
    pub pack_id: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default)]
    pub rules: Vec<PackAstRule>,
    #[serde(default)]
    pub adrs: Vec<PackAdrEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critic_packs: Vec<CortexPack>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEvalSummary {
    pub rule_id: String,
    pub language: String,
    pub ok: bool,
    pub must_catch_total: usize,
    pub must_catch_matched: usize,
    pub must_pass_total: usize,
    pub must_pass_false_positives: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePackVerifyReport {
    pub ok: bool,
    #[serde(default)]
    pub schema_version: String,
    pub pack_id: String,
    pub version: String,
    pub canonical_digest: String,
    pub signature_present: bool,
    pub signature_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_signer_id: Option<String>,
    pub rules_checked: usize,
    pub adrs_checked: usize,
    #[serde(default)]
    pub critic_packs_checked: usize,
    pub rule_results: Vec<RuleEvalSummary>,
    pub adr_reports: Vec<AdrLintReport>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackArtifact {
    pub id_or_uid: String,
    pub rel_filename: String,
    pub blake3_hex: String,
    pub epistemic_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackInstallReceipt {
    #[serde(default)]
    pub schema_version: String,
    pub pack_id: String,
    pub version: String,
    #[serde(default = "default_receipt_source_kind")]
    pub source_kind: String,
    pub canonical_digest: String,
    pub signature_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_signer_id: Option<String>,
    pub epistemic_status: String,
    pub installed_at: String,
    #[serde(default)]
    pub installed_rules: Vec<InstalledPackArtifact>,
    #[serde(default)]
    pub installed_adrs: Vec<InstalledPackArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed_critic_packs: Vec<InstalledPackArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulePackError {
    Tamper(String),
    VerificationFailed(Box<RulePackVerifyReport>),
    IoOrUsage(String),
}

impl fmt::Display for RulePackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tamper(msg) => {
                if msg.starts_with("POLICY_TAMPER_DETECTED") {
                    f.write_str(msg)
                } else {
                    write!(f, "POLICY_TAMPER_DETECTED: {msg}")
                }
            }
            Self::VerificationFailed(rep) => write!(
                f,
                "RULE_PACK_VERIFY_FAILED (`{}`): {}",
                rep.pack_id,
                rep.errors.join("; ")
            ),
            Self::IoOrUsage(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for RulePackError {}

/// Verify the FULL ancestor directory chain (grandparent, parent, and leaf) via `symlink_metadata`
/// so symlinked grandparent or parent directories cannot escape workspace boundaries.
pub fn verify_no_symlink_chain(path: &Path) -> Result<(), String> {
    crate::fs_safe::verify_no_symlink_chain_full(path)
}

/// Validate a `RulePackManifest::pack_id` slug (`[A-Za-z0-9._-]`, no leading `.`, no `..`, no whitespace).
pub fn is_valid_pack_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s == s.trim()
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate a `PackAstRule::id` slug (`[A-Za-z0-9_-]`, no dots/path separators/whitespace).
pub fn is_valid_rule_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s == s.trim()
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate `RulePackManifest::version`: strict bounded ASCII `[A-Za-z0-9._+-]`, rejecting `@`,
/// whitespace, control bytes, leading `.`, and `..` (`ADR-0025` §1.1).
pub fn is_valid_pack_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_RULE_PACK_VERSION_LEN
        && s == s.trim()
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Validate a bounded lowercase v1.1 `RulePackManifest::tags` entry (`[a-z0-9][a-z0-9_-]{0,63}`).
pub fn is_valid_pack_tag(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_RULE_PACK_TAG_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

/// Strictly validate that `filename` is a single safe leaf filename inside its fixed root directory
/// with an extension in `allowed_exts` (rejecting empty, `> 128`, `..`, `/`, `\`, NUL, leading `.`,
/// or multi-component paths; `ADR-0025` §2.1).
pub fn is_safe_leaf_filename(filename: &str, allowed_exts: &[&str]) -> bool {
    if filename.is_empty()
        || filename.len() > 128
        || filename != filename.trim()
        || filename.starts_with('.')
        || filename.contains("..")
        || filename.contains(['\0', '\\', '/'])
        || filename.chars().any(char::is_control)
    {
        return false;
    }
    let p = Path::new(filename);
    let mut comps = p.components();
    let is_single_normal =
        matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none();
    if !is_single_normal {
        return false;
    }
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| allowed_exts.iter().any(|ok| ext.eq_ignore_ascii_case(ok)))
}
