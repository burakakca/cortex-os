//! Strict `RulePackManifest` YAML/JSON parser with raw-key v1.0 anti-smuggling and
//! `O_NOFOLLOW | O_NONBLOCK` file loader (`ADR-0025` §1.1 & §1.3).

#![forbid(unsafe_code)]

use super::{
    MAX_RULE_PACK_BYTES, RULE_PACK_SCHEMA_VERSION, RULE_PACK_SCHEMA_VERSION_V1, RulePackManifest,
    verify_no_symlink_chain,
};
use std::path::Path;
use std::{fs, io};

/// Strictly parse a YAML or JSON `RulePackManifest`, inspecting raw top-level keys BEFORE typed
/// deserialization to reject smuggled v1.1 fields (`tags`, `critic_packs` — even when explicitly
/// empty `[]`) inside `schema_version: "1.0"` manifests (`ADR-0025` §1.3).
pub fn parse_rule_pack_manifest_str(
    raw: &str,
    source_hint: &str,
) -> Result<RulePackManifest, String> {
    if raw.len() > MAX_RULE_PACK_BYTES {
        return Err(format!(
            "rule pack `{source_hint}` exceeds {MAX_RULE_PACK_BYTES} bytes limit"
        ));
    }
    let raw_val: serde_yaml::Value = serde_yaml::from_str(raw)
        .map_err(|e| format!("invalid rule pack manifest `{source_hint}`: {e}"))?;
    let Some(map) = raw_val.as_mapping() else {
        return Err(format!(
            "invalid rule pack manifest `{source_hint}`: root document must be a mapping/object"
        ));
    };

    let effective_ver = match map.get(serde_yaml::Value::String("schema_version".to_string())) {
        None => RULE_PACK_SCHEMA_VERSION_V1,
        Some(serde_yaml::Value::String(s)) => match s.as_str() {
            RULE_PACK_SCHEMA_VERSION_V1 => RULE_PACK_SCHEMA_VERSION_V1,
            RULE_PACK_SCHEMA_VERSION => RULE_PACK_SCHEMA_VERSION,
            other => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: unsupported rule pack `schema_version` `{other}` in `{source_hint}` (expected exact `1.0` or `1.1`)"
                ));
            }
        },
        Some(_) => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: non-string `schema_version` in rule pack `{source_hint}`"
            ));
        }
    };

    if effective_ver == RULE_PACK_SCHEMA_VERSION_V1 {
        for forbidden in ["tags", "critic_packs"] {
            if map.contains_key(serde_yaml::Value::String(forbidden.to_string())) {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: v1.1 key `{forbidden}` is forbidden in rule pack `{source_hint}` with schema_version `1.0`"
                ));
            }
        }
    }

    let manifest: RulePackManifest = serde_yaml::from_str(raw)
        .map_err(|e| format!("invalid rule pack manifest `{source_hint}`: {e}"))?;
    if !matches!(
        manifest.schema_version.as_str(),
        RULE_PACK_SCHEMA_VERSION_V1 | RULE_PACK_SCHEMA_VERSION
    ) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: unsupported rule pack `schema_version` `{}` in `{source_hint}`",
            manifest.schema_version
        ));
    }
    Ok(manifest)
}

/// Load a `RulePackManifest` (`YAML` or `JSON`, `<= 512 KiB`) via `symlink_metadata` +
/// `O_NOFOLLOW | O_NONBLOCK`, enforcing v1.0 raw-key anti-smuggling and `deny_unknown_fields`.
pub fn load_rule_pack_nofollow(path: &Path) -> Result<RulePackManifest, String> {
    verify_no_symlink_chain(path)?;
    if let Err(e) = fs::symlink_metadata(path) {
        return Err(if e.kind() == io::ErrorKind::NotFound {
            format!("rule pack not found: `{}`", path.display())
        } else {
            format!("cannot stat `{}`: {e}", path.display())
        });
    }
    let raw = crate::fs_safe::read_to_string_nofollow(path, MAX_RULE_PACK_BYTES).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) || e.kind() == io::ErrorKind::PermissionDenied {
            format!(
                "POLICY_TAMPER_DETECTED: cannot open `{}` safely: {e}",
                path.display()
            )
        } else if e.to_string().contains("non-regular") {
            format!(
                "POLICY_TAMPER_DETECTED: `{}` is not a regular file",
                path.display()
            )
        } else {
            format!("cannot read rule pack `{}`: {e}", path.display())
        }
    })?;
    parse_rule_pack_manifest_str(&raw, &path.display().to_string())
}
