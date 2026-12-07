//! `.cortex-pack` cartridge schema types, bounded constants, and strict `ADR-0025` §4.4 validation.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io;

/// Upper bound (`512 KiB`) when reading a `.pack` cartridge file from `.cortex-pack/`.
pub const MAX_PACK_FILE_BYTES: usize = 512 * 1024;

/// Maximum directory recursion depth when walking `.cortex-pack/` (`ADR-0025` §4.5).
pub const MAX_PACK_DIR_DEPTH: usize = 8;

/// Maximum number of `.pack` files loaded recursively from `.cortex-pack/` (`ADR-0025` §4.5).
pub const MAX_PACK_FILES_CAP: usize = 512;

/// Maximum number of rules in `critic_rules` or `hop_templates` per `.cortex-pack` cartridge.
pub const MAX_PACK_RULES: usize = 64;

/// Maximum number of items in bounded metadata/routing/guard lists per `.cortex-pack` cartridge.
pub const MAX_PACK_LIST_ITEMS: usize = 64;

/// Maximum UTF-8 byte length for a single tag, glob, keyword, or signal token in `.cortex-pack`.
pub const MAX_PACK_TOKEN_LEN: usize = 256;

/// Maximum UTF-8 byte length for a single prose text field (`title`, `description`, `hop_*`, etc.).
pub const MAX_PACK_PROSE_LEN: usize = 2048;

/// Strictly allowed `.cortex-pack` cartridge `schema_version` values (`ADR-0025` §4.4).
pub const ALLOWED_CORTEX_PACK_SCHEMA_VERSIONS: &[&str] = &["3.3.0", "3.4.0"];

/// Strictly allowed [`PackRule::severity`] values (`ADR-0025` §4.4).
pub const ALLOWED_PACK_RULE_SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "info"];

#[derive(Debug)]
pub enum CriticPackError {
    Io(io::Error),
    Parse {
        source_hint: String,
        reason: String,
    },
    DigestMismatch {
        pack_id: String,
        expected: String,
        actual: String,
    },
    InvalidSchema(String),
    DuplicatePackId(String),
}

impl std::fmt::Display for CriticPackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, ".cortex-pack I/O error: {e}"),
            Self::Parse {
                source_hint,
                reason,
            } => write!(f, "failed to parse `{source_hint}`: {reason}"),
            Self::DigestMismatch {
                pack_id,
                expected,
                actual,
            } => write!(
                f,
                "BLAKE3 digest mismatch on pack `{pack_id}`: expected {expected}, computed {actual}"
            ),
            Self::InvalidSchema(msg) => write!(f, "invalid .cortex-pack schema: {msg}"),
            Self::DuplicatePackId(id) => write!(
                f,
                "POLICY_TAMPER_DETECTED: duplicate .cortex-pack `pack_id` `{id}`"
            ),
        }
    }
}

impl std::error::Error for CriticPackError {}

impl From<io::Error> for CriticPackError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

fn default_pack_schema_version() -> String {
    "3.3.0".to_string()
}

fn default_severity() -> String {
    "high".to_string()
}

/// Optional declarative routing guard block suppressing false-positive keyword-only cartridge
/// activation in excluded contexts when no explicit domain signal is present (`ADR-0025` §4.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PackRoutingGuards {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_path_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_context_keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ambiguous_keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_any_signal: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackRule {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub match_path_globs: Vec<String>,
    #[serde(default)]
    pub match_keywords: Vec<String>,
    #[serde(default)]
    pub match_symbols: Vec<String>,
    pub hop_1_trigger: String,
    pub hop_2_propagation: String,
    pub hop_3_blast_radius: String,
    pub falsifiable_if: String,
    pub confidence: f64,
    #[serde(default)]
    pub axiom_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CortexPack {
    #[serde(default = "default_pack_schema_version")]
    pub schema_version: String,
    pub pack_id: String,
    #[serde(default = "default_pack_schema_version")]
    pub version: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub priority: u32,
    #[serde(default)]
    pub domain_tags: Vec<String>,
    #[serde(default)]
    pub guardian_domains: Vec<String>,
    #[serde(default)]
    pub path_globs: Vec<String>,
    #[serde(default)]
    pub symbol_keywords: Vec<String>,
    #[serde(default)]
    pub axiom_refs: Vec<String>,
    #[serde(default)]
    pub blind_spots: Vec<String>,
    #[serde(default)]
    pub hop_templates: Vec<PackRule>,
    #[serde(default)]
    pub critic_rules: Vec<PackRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_guards: Option<PackRoutingGuards>,
    #[serde(
        default,
        alias = "content_digest",
        skip_serializing_if = "Option::is_none"
    )]
    pub blake3: Option<String>,
}

/// Return `true` iff `pack_id` is a safe ASCII cartridge slug (`[A-Za-z0-9][A-Za-z0-9_-]{0,127}`).
pub fn is_valid_cortex_pack_id(pack_id: &str) -> bool {
    let bytes = pack_id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'))
}

fn is_valid_pack_rule_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && !id.starts_with('.')
        && !id.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.'))
}

fn is_valid_cortex_pack_version(ver: &str) -> bool {
    !ver.is_empty()
        && ver.len() <= 64
        && !ver.starts_with('.')
        && !ver.contains("..")
        && ver
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn validate_token_list(
    items: &[String],
    field_name: &str,
    source_hint: &str,
    is_glob: bool,
) -> Result<(), CriticPackError> {
    if items.len() > MAX_PACK_LIST_ITEMS {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` `{field_name}` has {} entries (max {MAX_PACK_LIST_ITEMS})",
            items.len()
        )));
    }
    for item in items {
        if item.len() > MAX_PACK_TOKEN_LEN {
            return Err(CriticPackError::InvalidSchema(format!(
                "pack `{source_hint}` `{field_name}` entry exceeds {MAX_PACK_TOKEN_LEN} bytes"
            )));
        }
        if item.bytes().any(|b| b == 0) || item.chars().any(char::is_control) {
            return Err(CriticPackError::InvalidSchema(format!(
                "pack `{source_hint}` `{field_name}` entry contains forbidden control character"
            )));
        }
        if item.trim().is_empty() {
            return Err(CriticPackError::InvalidSchema(format!(
                "pack `{source_hint}` `{field_name}` contains empty entry"
            )));
        }
        if is_glob {
            let trimmed = item.trim();
            if trimmed.contains('\\') || trimmed.split('/').any(|seg| seg == "..") {
                return Err(CriticPackError::InvalidSchema(format!(
                    "pack `{source_hint}` `{field_name}` glob `{trimmed}` contains unsafe traversal"
                )));
            }
        }
    }
    Ok(())
}

fn validate_prose_field(
    value: &str,
    field_name: &str,
    source_hint: &str,
) -> Result<(), CriticPackError> {
    if value.len() > MAX_PACK_PROSE_LEN {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` `{field_name}` exceeds {MAX_PACK_PROSE_LEN} bytes"
        )));
    }
    if value.bytes().any(|b| b == 0)
        || value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` `{field_name}` contains forbidden control character"
        )));
    }
    Ok(())
}

fn validate_pack_rule_list(
    rules: &[PackRule],
    list_name: &str,
    source_hint: &str,
) -> Result<(), CriticPackError> {
    if rules.len() > MAX_PACK_RULES {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` `{list_name}` has {} rules (max {MAX_PACK_RULES})",
            rules.len()
        )));
    }
    let mut seen_ids: HashSet<String> = HashSet::with_capacity(rules.len());
    for rule in rules {
        if !is_valid_pack_rule_id(&rule.id) {
            return Err(CriticPackError::InvalidSchema(format!(
                "pack `{source_hint}` `{list_name}` has invalid rule id `{}`",
                rule.id
            )));
        }
        if !seen_ids.insert(rule.id.to_ascii_lowercase()) {
            return Err(CriticPackError::InvalidSchema(format!(
                "pack `{source_hint}` `{list_name}` has duplicate rule id `{}`",
                rule.id
            )));
        }
        if !ALLOWED_PACK_RULE_SEVERITIES.contains(&rule.severity.as_str()) {
            return Err(CriticPackError::InvalidSchema(format!(
                "pack `{source_hint}` rule `{}` has unsupported severity `{}` (allowed: critical, high, medium, low, info)",
                rule.id, rule.severity
            )));
        }
        let c = rule.confidence;
        if !c.is_finite() || (c == 0.0 && c.is_sign_negative()) || !(0.0..=1.0).contains(&c) {
            return Err(CriticPackError::InvalidSchema(format!(
                "pack `{source_hint}` rule `{}` has invalid confidence `{c}` (must be finite non-negative-zero in 0.0..=1.0)",
                rule.id
            )));
        }
        validate_prose_field(&rule.title, "rule.title", source_hint)?;
        validate_prose_field(&rule.hop_1_trigger, "rule.hop_1_trigger", source_hint)?;
        validate_prose_field(
            &rule.hop_2_propagation,
            "rule.hop_2_propagation",
            source_hint,
        )?;
        validate_prose_field(
            &rule.hop_3_blast_radius,
            "rule.hop_3_blast_radius",
            source_hint,
        )?;
        validate_prose_field(&rule.falsifiable_if, "rule.falsifiable_if", source_hint)?;
        validate_token_list(
            &rule.match_path_globs,
            "match_path_globs",
            source_hint,
            true,
        )?;
        validate_token_list(&rule.match_keywords, "match_keywords", source_hint, false)?;
        validate_token_list(&rule.match_symbols, "match_symbols", source_hint, false)?;
        validate_token_list(&rule.axiom_refs, "rule.axiom_refs", source_hint, false)?;
    }
    Ok(())
}

/// Strictly validate all `ADR-0025` §4.4 schema invariants on a [`CortexPack`].
pub fn validate_cortex_pack_schema(
    pack: &CortexPack,
    source_hint: &str,
) -> Result<(), CriticPackError> {
    if !ALLOWED_CORTEX_PACK_SCHEMA_VERSIONS.contains(&pack.schema_version.as_str()) {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` has unsupported `schema_version` `{}` (expected exact `3.3.0` or `3.4.0`)",
            pack.schema_version
        )));
    }
    if !is_valid_cortex_pack_id(&pack.pack_id) {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` has invalid `pack_id` `{}`",
            pack.pack_id
        )));
    }
    if !is_valid_cortex_pack_version(&pack.version) {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` has invalid `version` `{}`",
            pack.version
        )));
    }
    validate_prose_field(&pack.title, "title", source_hint)?;
    validate_prose_field(&pack.description, "description", source_hint)?;
    validate_token_list(&pack.domain_tags, "domain_tags", source_hint, false)?;
    validate_token_list(
        &pack.guardian_domains,
        "guardian_domains",
        source_hint,
        false,
    )?;
    validate_token_list(&pack.path_globs, "path_globs", source_hint, true)?;
    validate_token_list(&pack.symbol_keywords, "symbol_keywords", source_hint, false)?;
    validate_token_list(&pack.axiom_refs, "axiom_refs", source_hint, false)?;
    if pack.blind_spots.len() > MAX_PACK_LIST_ITEMS {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` `blind_spots` has {} entries (max {MAX_PACK_LIST_ITEMS})",
            pack.blind_spots.len()
        )));
    }
    for bs in &pack.blind_spots {
        validate_prose_field(bs, "blind_spots", source_hint)?;
    }
    if let Some(ref guards) = pack.routing_guards {
        validate_token_list(
            &guards.exclude_path_globs,
            "routing_guards.exclude_path_globs",
            source_hint,
            true,
        )?;
        validate_token_list(
            &guards.exclude_context_keywords,
            "routing_guards.exclude_context_keywords",
            source_hint,
            false,
        )?;
        validate_token_list(
            &guards.ambiguous_keywords,
            "routing_guards.ambiguous_keywords",
            source_hint,
            false,
        )?;
        validate_token_list(
            &guards.require_any_signal,
            "routing_guards.require_any_signal",
            source_hint,
            false,
        )?;
    }
    validate_pack_rule_list(&pack.hop_templates, "hop_templates", source_hint)?;
    validate_pack_rule_list(&pack.critic_rules, "critic_rules", source_hint)?;
    Ok(())
}
