//! Cryptographically verified Git-tracked ADR lifecycle ledger (`_cortex/adr_lifecycle.json`)
//! (`ADR-20261222-9807F7`): canonical schema, fail-closed duplicate-key parsing, dual-level
//! bounded revision monotonicity, `cortex-adr-lifecycle-v1` SSHSIG verification, and host-local
//! solo keyed-MAC trust pinning.

#![forbid(unsafe_code)]

pub mod sigs;
pub mod solo_pin;
mod validate;

use crate::fs_safe::verify_dir_chain_nofollow;
use crate::ipc_auth::fill_os_csprng_bytes;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub use sigs::{
    AdrLifecycleSigAuditResult, canonical_adr_lifecycle_signing_payload, sign_adr_lifecycle_sshsig,
    verify_adr_lifecycle_entry_against_policy,
    verify_adr_lifecycle_entry_against_policy_with_strict_base, verify_adr_lifecycle_signature,
    verify_newly_appended_lifecycle_signatures,
};
#[cfg(test)]
pub use sigs::sign_adr_lifecycle_test_ring;
pub use solo_pin::{
    SoloPinOutcome, preflight_solo_lifecycle_pin_dir, solo_lifecycle_pin_path,
    verify_solo_lifecycle_pin, write_solo_lifecycle_pin,
};
pub use validate::{
    generate_adr_lifecycle_ledger_id, is_strict_utc_rfc3339, is_valid_lowercase_hex,
    parse_and_validate_adr_lifecycle_ledger, serialize_adr_lifecycle_ledger,
    validate_adr_lifecycle_entry, validate_adr_lifecycle_ledger, validate_lifecycle_ledger_transition,
    validate_lifecycle_reason,
};

/// Canonical workspace-relative path of the Git-tracked ADR lifecycle ledger.
pub const ADR_LIFECYCLE_LEDGER_REL_PATH: &str = "_cortex/adr_lifecycle.json";

/// Active schema version for `_cortex/adr_lifecycle.json`.
pub const ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION: &str = "1.0";

/// Hard upper bound (`512 KiB`) on `_cortex/adr_lifecycle.json`.
pub const MAX_ADR_LIFECYCLE_LEDGER_BYTES: usize = 512 * 1024;

/// Hard upper bound on entries in `_cortex/adr_lifecycle.json`.
pub const MAX_ADR_LIFECYCLE_ENTRIES: usize = 2048;

/// Maximum permitted ledger or entry revision value (defeats `u64::MAX` revision exhaustion).
pub const MAX_ADR_LIFECYCLE_REVISION: u64 = 1_000_000_000;

/// Maximum single-diff revision jump for outer `ledger.revision` or per-entry `entry.revision`.
pub const MAX_ADR_LIFECYCLE_REVISION_STEP: u64 = 64;

/// Maximum SSHSIG signatures permitted on a single lifecycle entry.
pub const MAX_ADR_LIFECYCLE_SIGNATURES_PER_ENTRY: usize = 64;

/// Maximum byte length of one armored SSHSIG signature string.
pub const MAX_ADR_LIFECYCLE_SIGNATURE_BYTES: usize = 4096;

/// Maximum UTF-8 byte length of `reason` or `contest_reason`.
pub const MAX_ADR_LIFECYCLE_REASON_BYTES: usize = 512;

/// Maximum byte length of a strict UTC RFC-3339 timestamp string.
pub const MAX_UTC_TIMESTAMP_BYTES: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdrLifecycleStatus {
    Active,
    Deprecated,
}

impl AdrLifecycleStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deprecated => "deprecated",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdrContestStatus {
    #[default]
    None,
    Contested,
    Resolved,
}

impl AdrContestStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Contested => "contested",
            Self::Resolved => "resolved",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "none" => Some(Self::None),
            "contested" => Some(Self::Contested),
            "resolved" => Some(Self::Resolved),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdrRevocationKind {
    SupersededByEvolution,
    FailedInProduction,
    VetoedSecurity,
    OutOfScope,
}

impl AdrRevocationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SupersededByEvolution => "superseded_by_evolution",
            Self::FailedInProduction => "failed_in_production",
            Self::VetoedSecurity => "vetoed_security",
            Self::OutOfScope => "out_of_scope",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "superseded_by_evolution" => Some(Self::SupersededByEvolution),
            "failed_in_production" => Some(Self::FailedInProduction),
            "vetoed_security" => Some(Self::VetoedSecurity),
            "out_of_scope" => Some(Self::OutOfScope),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdrLifecycleSignature {
    pub signer: String,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<String>,
}

/// All non-signature fields of an [`AdrLifecycleEntry`], used to differentiate pure `--co-sign`
/// signature appends from semantic state changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdrLifecycleSemanticState<'a> {
    pub revision: u64,
    pub status: AdrLifecycleStatus,
    pub target_bound_digest: &'a str,
    pub last_reviewed_at: Option<&'a str>,
    pub contest_status: AdrContestStatus,
    pub contest_reason: Option<&'a str>,
    pub revocation_kind: Option<AdrRevocationKind>,
    pub superseded_by: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub updated_at: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdrLifecycleEntry {
    pub revision: u64,
    pub status: AdrLifecycleStatus,
    pub target_bound_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<String>,
    #[serde(default)]
    pub contest_status: AdrContestStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contest_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_kind: Option<AdrRevocationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<AdrLifecycleSignature>,
}

impl AdrLifecycleEntry {
    pub fn semantic_state(&self) -> AdrLifecycleSemanticState<'_> {
        AdrLifecycleSemanticState {
            revision: self.revision,
            status: self.status,
            target_bound_digest: self.target_bound_digest.as_str(),
            last_reviewed_at: self.last_reviewed_at.as_deref(),
            contest_status: self.contest_status,
            contest_reason: self.contest_reason.as_deref(),
            revocation_kind: self.revocation_kind,
            superseded_by: self.superseded_by.as_deref(),
            reason: self.reason.as_deref(),
            updated_at: self.updated_at.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdrLifecycleLedger {
    pub schema_version: String,
    pub ledger_id: String,
    pub revision: u64,
    #[serde(deserialize_with = "deserialize_unique_entries_map")]
    pub entries: BTreeMap<String, AdrLifecycleEntry>,
}

impl AdrLifecycleLedger {
    /// Lookup an entry by exact or ASCII-case-insensitive UID (keys are validated case-uniquely).
    pub fn get_entry_ci(&self, uid: &str) -> Option<(&String, &AdrLifecycleEntry)> {
        if let Some((k, v)) = self.entries.get_key_value(uid) {
            return Some((k, v));
        }
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(uid))
    }
}

/// Outcome of validating a transition from `base` (optional) to `head` ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerTransitionKind {
    Unchanged,
    PureCoSign {
        co_signed_uids: BTreeSet<String>,
    },
    SemanticChange {
        added_uids: BTreeSet<String>,
        modified_uids: BTreeSet<String>,
    },
}

fn deserialize_unique_entries_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, AdrLifecycleEntry>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueEntriesVisitor;

    impl<'de> Visitor<'de> for UniqueEntriesVisitor {
        type Value = BTreeMap<String, AdrLifecycleEntry>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object mapping unique ADR UIDs to lifecycle entries")
        }

        fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
        where
            M: MapAccess<'de>,
        {
            let mut map = BTreeMap::new();
            let mut seen_upper = HashSet::new();
            while let Some((key, val)) = access.next_entry::<String, AdrLifecycleEntry>()? {
                if map.len() >= MAX_ADR_LIFECYCLE_ENTRIES {
                    return Err(serde::de::Error::custom(format!(
                        "ADR lifecycle ledger exceeds max {MAX_ADR_LIFECYCLE_ENTRIES} entries"
                    )));
                }
                let upper = key.to_ascii_uppercase();
                if !seen_upper.insert(upper) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate or case-colliding ADR UID key `{key}` in lifecycle ledger"
                    )));
                }
                map.insert(key, val);
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(UniqueEntriesVisitor)
}

/// Loaded `_cortex/adr_lifecycle.json` payload: `(parsed_ledger, raw_bytes, raw_blake3)`.
pub type LoadedAdrLifecycleLedger = (AdrLifecycleLedger, Vec<u8>, [u8; 32]);

/// Load `<workspace_root>/_cortex/adr_lifecycle.json` via `O_NOFOLLOW | O_NONBLOCK`, returning
/// `Ok(None)` if `_cortex` or the file does not exist, or `Err` on symlink/tamper/parse failure.
pub fn load_adr_lifecycle_ledger_nofollow_with_raw(
    workspace_root: &Path,
) -> io::Result<Option<LoadedAdrLifecycleLedger>> {
    let Some(cortex_dir) = verify_dir_chain_nofollow(workspace_root, &["_cortex"])? else {
        return Ok(None);
    };
    let ledger_path = cortex_dir.join("adr_lifecycle.json");
    match fs::symlink_metadata(&ledger_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "_cortex/adr_lifecycle.json must be a regular non-symlink file",
            ));
        }
        Ok(_) => {}
    }

    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&ledger_path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() || meta.len() > MAX_ADR_LIFECYCLE_LEDGER_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "_cortex/adr_lifecycle.json invalid or exceeds 512 KiB cap",
        ));
    }
    let mut raw = Vec::with_capacity(meta.len() as usize + 1);
    (&mut f)
        .take((MAX_ADR_LIFECYCLE_LEDGER_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_ADR_LIFECYCLE_LEDGER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "_cortex/adr_lifecycle.json read exceeded 512 KiB cap",
        ));
    }
    let digest = *blake3::hash(&raw).as_bytes();
    let parsed = parse_and_validate_adr_lifecycle_ledger(&raw)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    Ok(Some((parsed, raw, digest)))
}

/// Locate the enclosing Git repository root from `md_path` (up to 32 ancestors, non-symlink `.git`).
pub fn find_enclosing_git_root_nofollow(md_path: &Path) -> Option<PathBuf> {
    let abs_path = if md_path.is_absolute() {
        md_path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(md_path)
    } else {
        md_path.to_path_buf()
    };
    let start = abs_path.parent().unwrap_or_else(|| Path::new("."));
    let mut cursor: PathBuf = if start.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        start.to_path_buf()
    };
    for _ in 0..32 {
        let dot_git = cursor.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git)
            && !meta.file_type().is_symlink()
            && (meta.file_type().is_dir() || meta.file_type().is_file())
        {
            return Some(if cursor.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                cursor
            });
        }
        if !cursor.pop() {
            break;
        }
    }
    None
}

/// Atomically write `_cortex/adr_lifecycle.json` (`0644`, `O_NOFOLLOW`, non-symlink `_cortex` dir),
/// returning the exact written raw bytes and their `BLAKE3` digest for host-local solo pinning.
pub fn write_adr_lifecycle_ledger_atomic_nofollow(
    workspace_root: &Path,
    ledger: &AdrLifecycleLedger,
) -> io::Result<(Vec<u8>, [u8; 32])> {
    let bytes = serialize_adr_lifecycle_ledger(ledger)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let cortex_dir = workspace_root.join("_cortex");
    match fs::symlink_metadata(&cortex_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o755).create(&cortex_dir)?;
        }
        Err(e) => return Err(e),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "_cortex must be a non-symlink directory",
            ));
        }
        Ok(_) => {}
    }

    let final_path = cortex_dir.join("adr_lifecycle.json");
    if let Ok(m) = fs::symlink_metadata(&final_path)
        && (m.file_type().is_symlink() || !m.file_type().is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "_cortex/adr_lifecycle.json must be a regular non-symlink file",
        ));
    }

    let mut nonce = [0u8; 8];
    fill_os_csprng_bytes(&mut nonce)?;
    let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = cortex_dir.join(format!(".adr_lifecycle.json.tmp.{nonce_hex}"));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)?;
    if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    let digest = *blake3::hash(&bytes).as_bytes();
    Ok((bytes, digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(rev: u64, status: AdrLifecycleStatus) -> AdrLifecycleEntry {
        AdrLifecycleEntry {
            revision: rev,
            status,
            target_bound_digest: "a".repeat(64),
            last_reviewed_at: Some("2026-12-22T10:00:00Z".to_string()),
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: (status == AdrLifecycleStatus::Deprecated)
                .then_some(AdrRevocationKind::OutOfScope),
            superseded_by: None,
            reason: None,
            updated_at: "2026-12-22T10:00:00Z".to_string(),
            signatures: Vec::new(),
        }
    }

    #[test]
    fn strict_utc_rfc3339_rejects_offsets_garbage_and_invalid_dates() {
        assert!(is_strict_utc_rfc3339("2026-12-22T10:00:00Z"));
        assert!(is_strict_utc_rfc3339("2026-12-22T10:00:00.123456Z"));
        assert!(!is_strict_utc_rfc3339("2026-12-22T10:00:00+09:00"));
        assert!(!is_strict_utc_rfc3339("2026-12-22T10:00:00Zgarbage"));
        assert!(!is_strict_utc_rfc3339("2026-12-22 10:00:00Z"));
        assert!(!is_strict_utc_rfc3339("2026-02-29T10:00:00Z"));
        assert!(!is_strict_utc_rfc3339(" 2026-12-22T10:00:00Z"));
    }

    #[test]
    fn parser_rejects_empty_ledger_and_case_colliding_uid_keys() {
        let empty = r#"{"schema_version":"1.0","ledger_id":"0123456789abcdef0123456789abcdef","revision":1,"entries":{}}"#;
        assert!(parse_and_validate_adr_lifecycle_ledger(empty.as_bytes()).is_err());

        let dup = format!(
            r#"{{"schema_version":"1.0","ledger_id":"0123456789abcdef0123456789abcdef","revision":1,"entries":{{"ADR-0001":{e},"adr-0001":{e}}}}}"#,
            e = serde_json::to_string(&sample_entry(1, AdrLifecycleStatus::Active)).unwrap()
        );
        assert!(parse_and_validate_adr_lifecycle_ledger(dup.as_bytes()).is_err());
    }

    #[test]
    fn transition_allows_pure_cosign_exact_revision_and_blocks_post_deprecation_tamper() {
        let mut base = AdrLifecycleLedger {
            schema_version: "1.0".to_string(),
            ledger_id: "0123456789abcdef0123456789abcdef".to_string(),
            revision: 1,
            entries: BTreeMap::from([(
                "ADR-0001".to_string(),
                sample_entry(1, AdrLifecycleStatus::Deprecated),
            )]),
        };
        base.entries.get_mut("ADR-0001").unwrap().signatures.push(
            AdrLifecycleSignature {
                signer: "alice".to_string(),
                sig: format!("{}alice:{}", crate::maintainers::TEST_RING_LIFECYCLE_SIG_PREFIX, "b".repeat(64)),
                signed_at: Some("2026-12-22T10:00:00Z".to_string()),
            },
        );

        // Pure co-sign append with exact revision passes.
        let mut cosigned = base.clone();
        cosigned.entries.get_mut("ADR-0001").unwrap().signatures.push(
            AdrLifecycleSignature {
                signer: "bob".to_string(),
                sig: format!("{}bob:{}", crate::maintainers::TEST_RING_LIFECYCLE_SIG_PREFIX, "c".repeat(64)),
                signed_at: Some("2026-12-22T10:05:00Z".to_string()),
            },
        );
        assert_eq!(
            validate_lifecycle_ledger_transition(Some(&base), &cosigned).unwrap(),
            LedgerTransitionKind::PureCoSign {
                co_signed_uids: BTreeSet::from(["ADR-0001".to_string()])
            }
        );

        // Mutating outer revision on pure co-sign fails closed.
        let mut bad_rev = cosigned.clone();
        bad_rev.revision = 2;
        assert!(validate_lifecycle_ledger_transition(Some(&base), &bad_rev).is_err());

        // Mutating target_bound_digest on deprecated entry fails closed.
        let mut bad_dep = base.clone();
        bad_dep.revision = 2;
        let e = bad_dep.entries.get_mut("ADR-0001").unwrap();
        e.revision = 2;
        e.target_bound_digest = "f".repeat(64);
        e.superseded_by = Some("ADR-0002".to_string());
        assert!(validate_lifecycle_ledger_transition(Some(&base), &bad_dep).is_err());

        // Linking superseded_by None -> Some on deprecated entry succeeds.
        let mut good_sup = base.clone();
        good_sup.revision = 2;
        let e2 = good_sup.entries.get_mut("ADR-0001").unwrap();
        e2.revision = 2;
        e2.superseded_by = Some("ADR-0002".to_string());
        e2.updated_at = "2026-12-22T11:00:00Z".to_string();
        assert!(matches!(
            validate_lifecycle_ledger_transition(Some(&base), &good_sup).unwrap(),
            LedgerTransitionKind::SemanticChange { .. }
        ));
    }
}
