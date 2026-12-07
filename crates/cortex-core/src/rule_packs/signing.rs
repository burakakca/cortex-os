//! Domain-separated canonical payload hashing and `SSHSIG` signing for `RulePackManifest`
//! v1.0 (`cortex-adr-v1`) and v1.1 (`cortex-rule-pack-v1.1`, `ADR-0025` §1.3).

#![forbid(unsafe_code)]

use super::{
    PackAdrEntry, PackAstRule, RULE_PACK_SCHEMA_VERSION, RULE_PACK_SCHEMA_VERSION_V1,
    RulePackManifest, is_valid_pack_id,
};
use crate::critic::{CortexPack, validate_cortex_pack_schema};
use crate::maintainers::{sign_adr_ssh_keygen, sign_rule_pack_v1_1_ssh_keygen};
#[cfg(test)]
use crate::maintainers::{sign_adr_test_ring, sign_rule_pack_v1_1_test_ring};
use serde::Serialize;
use std::io;
use std::path::Path;

const DOMAIN_PREFIX_V1: &[u8] = b"cortex-rule-pack-v1\0";
const DOMAIN_PREFIX_V1_1: &[u8] = b"cortex-rule-pack-v1.1\0";

#[derive(Serialize)]
struct CanonicalPackSigningViewV1<'a> {
    schema_version: &'a str,
    pack_id: &'a str,
    version: &'a str,
    description: &'a str,
    rules: &'a [PackAstRule],
    adrs: &'a [PackAdrEntry],
}

#[derive(Serialize)]
struct CanonicalPackSigningViewV1_1<'a> {
    schema_version: &'a str,
    pack_id: &'a str,
    version: &'a str,
    description: &'a str,
    tags: &'a [String],
    rules: &'a [PackAstRule],
    adrs: &'a [PackAdrEntry],
    critic_packs: &'a [CortexPack],
}

/// Compute the fallible domain-separated canonical byte payload hashed by [`canonical_pack_digest`]
/// (`ADR-0025` §1.3):
/// - `"1.0"`: `b"cortex-rule-pack-v1\0" || serde_json::to_vec(&CanonicalPackSigningViewV1)`
///   (rejecting non-empty `tags`/`critic_packs` fail-closed; 100% byte-identical to legacy v1.0).
/// - `"1.1"`: validates all bundled `critic_packs` (including rejecting `NaN`, `+/-Inf`, and `-0.0`
///   floats before serialization), then `b"cortex-rule-pack-v1.1\0" || serde_json::to_vec(&CanonicalPackSigningViewV1_1)`.
pub fn canonical_pack_signing_payload(pack: &RulePackManifest) -> Result<Vec<u8>, String> {
    match pack.schema_version.as_str() {
        RULE_PACK_SCHEMA_VERSION_V1 => {
            if !pack.tags.is_empty() || !pack.critic_packs.is_empty() {
                return Err(
                    "v1.0 rule pack cannot contain `tags` or `critic_packs` (upgrade `schema_version` to `1.1`)"
                        .to_string(),
                );
            }
            let view = CanonicalPackSigningViewV1 {
                schema_version: RULE_PACK_SCHEMA_VERSION_V1,
                pack_id: pack.pack_id.trim(),
                version: pack.version.trim(),
                description: pack.description.trim(),
                rules: &pack.rules,
                adrs: &pack.adrs,
            };
            let json = serde_json::to_vec(&view)
                .map_err(|e| format!("failed serializing v1.0 rule pack signing payload: {e}"))?;
            let mut out = Vec::with_capacity(DOMAIN_PREFIX_V1.len() + json.len());
            out.extend_from_slice(DOMAIN_PREFIX_V1);
            out.extend_from_slice(&json);
            Ok(out)
        }
        RULE_PACK_SCHEMA_VERSION => {
            for cp in &pack.critic_packs {
                validate_cortex_pack_schema(cp, &cp.pack_id)
                    .map_err(|e| format!("invalid bundled critic_pack `{}`: {e}", cp.pack_id))?;
            }
            let view = CanonicalPackSigningViewV1_1 {
                schema_version: RULE_PACK_SCHEMA_VERSION,
                pack_id: pack.pack_id.trim(),
                version: pack.version.trim(),
                description: pack.description.trim(),
                tags: &pack.tags,
                rules: &pack.rules,
                adrs: &pack.adrs,
                critic_packs: &pack.critic_packs,
            };
            let json = serde_json::to_vec(&view)
                .map_err(|e| format!("failed serializing v1.1 rule pack signing payload: {e}"))?;
            let mut out = Vec::with_capacity(DOMAIN_PREFIX_V1_1.len() + json.len());
            out.extend_from_slice(DOMAIN_PREFIX_V1_1);
            out.extend_from_slice(&json);
            Ok(out)
        }
        other => Err(format!(
            "unsupported rule pack `schema_version` `{other}` (expected exact `1.0` or `1.1`)"
        )),
    }
}

/// Compute the deterministic fallible 64-hex lowercase `BLAKE3` digest over
/// [`canonical_pack_signing_payload`].
pub fn canonical_pack_digest(pack: &RulePackManifest) -> Result<String, String> {
    let payload = canonical_pack_signing_payload(pack)?;
    Ok(blake3::hash(&payload).to_hex().to_string())
}

/// Sign `pack` in-place using an Ed25519 SSH private key via `ssh-keygen -Y sign`, dispatching
/// cleanly on exact `schema_version`:
/// - `"1.0"` -> `cortex-adr-v1` namespace (100% N-1 byte-identical)
/// - `"1.1"` -> `cortex-rule-pack-v1.1` namespace (`ADR-0025` §1.3).
pub fn sign_rule_pack_ssh_keygen(
    pack: &mut RulePackManifest,
    privkey_path: &Path,
    maintainer_id: &str,
) -> io::Result<String> {
    let clean_id = pack.pack_id.trim().to_string();
    if !is_valid_pack_id(&clean_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid `pack_id` `{}` for signing", pack.pack_id),
        ));
    }
    pack.pack_id = clean_id;
    let digest = canonical_pack_digest(pack)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    let sig = match pack.schema_version.as_str() {
        RULE_PACK_SCHEMA_VERSION_V1 => sign_adr_ssh_keygen(privkey_path, &pack.pack_id, &digest)?,
        RULE_PACK_SCHEMA_VERSION => {
            sign_rule_pack_v1_1_ssh_keygen(privkey_path, &pack.pack_id, &digest)?
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported rule pack schema_version `{other}`"),
            ));
        }
    };
    pack.signer_id = Some(maintainer_id.trim().to_string());
    pack.signature = Some(sig.clone());
    Ok(sig)
}

/// Sign `pack` in-place using the deterministic keyed-`BLAKE3` test ring (unit tests only),
/// preserving strict v1.0 (`cortex-adr-v1`) vs v1.1 (`cortex-rule-pack-v1.1`) domain separation.
#[cfg(test)]
pub fn sign_rule_pack_test_ring(
    pack: &mut RulePackManifest,
    maintainer_id: &str,
    key: &[u8; 32],
) -> String {
    let clean_id = pack.pack_id.trim().to_string();
    pack.pack_id = clean_id;
    let digest = canonical_pack_digest(pack).expect("canonical_pack_digest for test ring");
    let sig = match pack.schema_version.as_str() {
        RULE_PACK_SCHEMA_VERSION_V1 => {
            sign_adr_test_ring(maintainer_id, key, &pack.pack_id, &digest)
        }
        RULE_PACK_SCHEMA_VERSION => {
            sign_rule_pack_v1_1_test_ring(maintainer_id, key, &pack.pack_id, &digest)
        }
        other => panic!("unsupported rule pack schema_version `{other}` in test ring"),
    };
    pack.signer_id = Some(maintainer_id.trim().to_string());
    pack.signature = Some(sig.clone());
    sig
}
