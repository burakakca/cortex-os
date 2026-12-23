//! Validation, parsing, serialization, and monotonic transition checks for
//! `_cortex/adr_lifecycle.json` (`ADR-20261222-9807F7`).

#![forbid(unsafe_code)]

use super::{
    ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION, AdrContestStatus, AdrLifecycleEntry, AdrLifecycleLedger,
    AdrLifecycleSignature, AdrLifecycleStatus, LedgerTransitionKind, MAX_ADR_LIFECYCLE_ENTRIES,
    MAX_ADR_LIFECYCLE_LEDGER_BYTES, MAX_ADR_LIFECYCLE_REASON_BYTES, MAX_ADR_LIFECYCLE_REVISION,
    MAX_ADR_LIFECYCLE_REVISION_STEP, MAX_ADR_LIFECYCLE_SIGNATURE_BYTES,
    MAX_ADR_LIFECYCLE_SIGNATURES_PER_ENTRY, MAX_UTC_TIMESTAMP_BYTES,
};
use crate::adr_registry::is_valid_adr_uid;
use crate::ipc_auth::fill_os_csprng_bytes;
use crate::maintainers::types::is_valid_maintainer_id;
use crate::util::{parse_canonical_utc_sort_key, parse_iso_epoch_days};
use std::collections::{BTreeSet, HashSet};
use std::io;

/// Validate strict UTC RFC-3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`, `<= 40` bytes,
/// valid civil leap-year date, zero whitespace, zero control chars, no non-UTC offsets).
pub fn is_strict_utc_rfc3339(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_UTC_TIMESTAMP_BYTES {
        return false;
    }
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    if !b.ends_with(b"Z") {
        return false;
    }
    if b.iter().any(|&c| c <= 0x20 || c >= 0x7f) {
        return false;
    }
    let mid = &b[19..b.len() - 1];
    if !mid.is_empty()
        && (mid[0] != b'.' || mid.len() < 2 || !mid[1..].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    parse_iso_epoch_days(s).is_some() && parse_canonical_utc_sort_key(s).is_some()
}

pub fn is_valid_lowercase_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn validate_lifecycle_reason(field: &str, reason: &str) -> Result<(), String> {
    if reason.trim().is_empty() {
        return Err(format!("{field} must not be empty or whitespace-only"));
    }
    if reason.len() > MAX_ADR_LIFECYCLE_REASON_BYTES {
        return Err(format!(
            "{field} exceeds {MAX_ADR_LIFECYCLE_REASON_BYTES}-byte cap"
        ));
    }
    if reason.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("{field} must not contain ASCII control characters"));
    }
    Ok(())
}

fn validate_signature_entry(uid: &str, sig: &AdrLifecycleSignature) -> Result<(), String> {
    if !is_valid_maintainer_id(&sig.signer) {
        return Err(format!(
            "entry `{uid}` has invalid maintainer signer handle `{}`",
            sig.signer
        ));
    }
    if sig.sig.is_empty() || sig.sig.len() > MAX_ADR_LIFECYCLE_SIGNATURE_BYTES {
        return Err(format!(
            "entry `{uid}` signature from `{}` exceeds 1..={MAX_ADR_LIFECYCLE_SIGNATURE_BYTES} byte cap",
            sig.signer
        ));
    }
    if sig
        .sig
        .bytes()
        .any(|b| (b < 0x20 && b != b'\n' && b != b'\r') || b >= 0x7f)
    {
        return Err(format!(
            "entry `{uid}` signature from `{}` contains forbidden control or non-ASCII bytes",
            sig.signer
        ));
    }
    let trimmed = sig.sig.trim();
    let has_ssh_header = trimmed.starts_with("-----BEGIN SSH SIGNATURE-----");
    #[cfg(test)]
    let has_test_prefix =
        trimmed.starts_with(crate::maintainers::TEST_RING_LIFECYCLE_SIG_PREFIX);
    #[cfg(not(test))]
    let has_test_prefix = false;
    if !has_ssh_header && !has_test_prefix {
        return Err(format!(
            "entry `{uid}` signature from `{}` must be an armored SSHSIG block",
            sig.signer
        ));
    }
    if let Some(ref ts) = sig.signed_at
        && !is_strict_utc_rfc3339(ts)
    {
        return Err(format!(
            "entry `{uid}` signature from `{}` has invalid strict UTC RFC-3339 signed_at",
            sig.signer
        ));
    }
    Ok(())
}

pub fn validate_adr_lifecycle_entry(uid: &str, entry: &AdrLifecycleEntry) -> Result<(), String> {
    if !is_valid_adr_uid(uid) {
        return Err(format!("invalid ADR UID `{uid}` in lifecycle ledger"));
    }
    if entry.revision < 1 || entry.revision > MAX_ADR_LIFECYCLE_REVISION {
        return Err(format!(
            "entry `{uid}` revision {} outside 1..={MAX_ADR_LIFECYCLE_REVISION}",
            entry.revision
        ));
    }
    if !is_valid_lowercase_hex(&entry.target_bound_digest, 64) {
        return Err(format!(
            "entry `{uid}` target_bound_digest must be 64 lowercase hex characters"
        ));
    }
    if !is_strict_utc_rfc3339(&entry.updated_at) {
        return Err(format!(
            "entry `{uid}` updated_at `{}` is not a strict UTC RFC-3339 timestamp",
            entry.updated_at
        ));
    }
    if let Some(ref lr) = entry.last_reviewed_at
        && !is_strict_utc_rfc3339(lr)
    {
        return Err(format!(
            "entry `{uid}` last_reviewed_at `{lr}` is not a strict UTC RFC-3339 timestamp"
        ));
    }
    match entry.contest_status {
        AdrContestStatus::None => {
            if entry.contest_reason.is_some() {
                return Err(format!(
                    "entry `{uid}` has contest_reason while contest_status is `none`"
                ));
            }
        }
        AdrContestStatus::Contested => {
            let reason = entry.contest_reason.as_deref().ok_or_else(|| {
                format!("entry `{uid}` with contest_status `contested` requires contest_reason")
            })?;
            validate_lifecycle_reason("contest_reason", reason)?;
        }
        AdrContestStatus::Resolved => {
            if let Some(ref cr) = entry.contest_reason {
                validate_lifecycle_reason("contest_reason", cr)?;
            }
        }
    }
    match entry.status {
        AdrLifecycleStatus::Active => {
            if entry.revocation_kind.is_some() || entry.superseded_by.is_some() {
                return Err(format!(
                    "entry `{uid}` is `active` and must not carry revocation_kind or superseded_by"
                ));
            }
        }
        AdrLifecycleStatus::Deprecated => {
            if entry.revocation_kind.is_none() {
                return Err(format!(
                    "entry `{uid}` is `deprecated` and requires revocation_kind"
                ));
            }
        }
    }
    if let Some(ref sup) = entry.superseded_by {
        if !is_valid_adr_uid(sup) {
            return Err(format!(
                "entry `{uid}` has invalid superseded_by UID `{sup}`"
            ));
        }
        if sup.eq_ignore_ascii_case(uid) {
            return Err(format!("entry `{uid}` cannot supersede itself"));
        }
    }
    if let Some(ref reason) = entry.reason {
        validate_lifecycle_reason("reason", reason)?;
    }
    if entry.signatures.len() > MAX_ADR_LIFECYCLE_SIGNATURES_PER_ENTRY {
        return Err(format!(
            "entry `{uid}` exceeds max {MAX_ADR_LIFECYCLE_SIGNATURES_PER_ENTRY} signatures"
        ));
    }
    let mut seen_signers = HashSet::new();
    for sig in &entry.signatures {
        validate_signature_entry(uid, sig)?;
        if !seen_signers.insert(sig.signer.to_ascii_lowercase()) {
            return Err(format!(
                "entry `{uid}` has duplicate signature for maintainer `{}`",
                sig.signer
            ));
        }
    }
    Ok(())
}

/// Validate a constructed [`AdrLifecycleLedger`] against all schema, cap, and entry invariants.
pub fn validate_adr_lifecycle_ledger(ledger: &AdrLifecycleLedger) -> Result<(), String> {
    if ledger.schema_version != ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION {
        return Err(format!(
            "unsupported ADR lifecycle ledger schema_version `{}` (expected `{ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION}`)",
            ledger.schema_version
        ));
    }
    if !is_valid_lowercase_hex(&ledger.ledger_id, 32) {
        return Err("ADR lifecycle ledger_id must be 32 lowercase hex characters".to_string());
    }
    if ledger.entries.is_empty() {
        return Err("ADR lifecycle ledger entries must not be empty".to_string());
    }
    if ledger.entries.len() > MAX_ADR_LIFECYCLE_ENTRIES {
        return Err(format!(
            "ADR lifecycle ledger exceeds max {MAX_ADR_LIFECYCLE_ENTRIES} entries"
        ));
    }
    if ledger.revision < 1 || ledger.revision > MAX_ADR_LIFECYCLE_REVISION {
        return Err(format!(
            "ADR lifecycle ledger revision {} outside 1..={MAX_ADR_LIFECYCLE_REVISION}",
            ledger.revision
        ));
    }
    for (uid, entry) in &ledger.entries {
        validate_adr_lifecycle_entry(uid, entry)?;
    }
    Ok(())
}

/// Parse and strictly validate `_cortex/adr_lifecycle.json` from raw bytes.
pub fn parse_and_validate_adr_lifecycle_ledger(raw: &[u8]) -> Result<AdrLifecycleLedger, String> {
    if raw.len() > MAX_ADR_LIFECYCLE_LEDGER_BYTES {
        return Err(format!(
            "ADR lifecycle ledger exceeds {MAX_ADR_LIFECYCLE_LEDGER_BYTES}-byte limit"
        ));
    }
    if raw.contains(&0) {
        return Err("ADR lifecycle ledger contains NUL byte".to_string());
    }
    let text = std::str::from_utf8(raw)
        .map_err(|e| format!("ADR lifecycle ledger is not valid UTF-8: {e}"))?;
    let ledger: AdrLifecycleLedger = serde_json::from_str(text)
        .map_err(|e| format!("ADR lifecycle ledger JSON parse error: {e}"))?;
    validate_adr_lifecycle_ledger(&ledger)?;
    Ok(ledger)
}

/// Serialize a validated ledger deterministically as pretty JSON with a single trailing newline.
pub fn serialize_adr_lifecycle_ledger(ledger: &AdrLifecycleLedger) -> Result<Vec<u8>, String> {
    validate_adr_lifecycle_ledger(ledger)?;
    let mut bytes = serde_json::to_vec_pretty(ledger)
        .map_err(|e| format!("ADR lifecycle ledger JSON serialization failed: {e}"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_ADR_LIFECYCLE_LEDGER_BYTES {
        return Err(format!(
            "serialized ADR lifecycle ledger exceeds {MAX_ADR_LIFECYCLE_LEDGER_BYTES}-byte limit"
        ));
    }
    Ok(bytes)
}

/// Mint a fresh 128-bit CSPRNG lowercase hex `ledger_id`.
pub fn generate_adr_lifecycle_ledger_id() -> io::Result<String> {
    let mut raw = [0u8; 16];
    fill_os_csprng_bytes(&mut raw)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Validate dual-level revision monotonicity, immutable `ledger_id`, anti-deletion, post-deprecation
/// immutability, monotonic `updated_at`/`last_reviewed_at`, and pure `--co-sign` superset rules.
pub fn validate_lifecycle_ledger_transition(
    base_opt: Option<&AdrLifecycleLedger>,
    head: &AdrLifecycleLedger,
) -> Result<LedgerTransitionKind, String> {
    validate_adr_lifecycle_ledger(head)?;
    let Some(base) = base_opt else {
        if head.revision > MAX_ADR_LIFECYCLE_REVISION_STEP {
            return Err(format!(
                "initial ADR lifecycle ledger revision {} exceeds max step {MAX_ADR_LIFECYCLE_REVISION_STEP}",
                head.revision
            ));
        }
        for (uid, entry) in &head.entries {
            if entry.revision > MAX_ADR_LIFECYCLE_REVISION_STEP {
                return Err(format!(
                    "initial entry `{uid}` revision {} exceeds max step {MAX_ADR_LIFECYCLE_REVISION_STEP}",
                    entry.revision
                ));
            }
        }
        return Ok(LedgerTransitionKind::SemanticChange {
            added_uids: head.entries.keys().cloned().collect(),
            modified_uids: BTreeSet::new(),
        });
    };

    validate_adr_lifecycle_ledger(base)?;
    if head.ledger_id != base.ledger_id {
        return Err(format!(
            "ADR_LIFECYCLE_ID_MUTATED: ledger_id changed from `{}` to `{}`",
            base.ledger_id, head.ledger_id
        ));
    }

    for base_uid in base.entries.keys() {
        if !head.entries.contains_key(base_uid) {
            return Err(format!(
                "ADR_LIFECYCLE_ENTRY_DELETED: entry `{base_uid}` was removed from lifecycle ledger"
            ));
        }
    }

    let mut added_uids = BTreeSet::new();
    let mut modified_semantic_uids = BTreeSet::new();
    let mut co_signed_uids = BTreeSet::new();

    for (uid, head_entry) in &head.entries {
        let Some(base_entry) = base.entries.get(uid) else {
            if head_entry.revision < 1 || head_entry.revision > MAX_ADR_LIFECYCLE_REVISION_STEP {
                return Err(format!(
                    "added entry `{uid}` revision {} outside 1..={MAX_ADR_LIFECYCLE_REVISION_STEP}",
                    head_entry.revision
                ));
            }
            added_uids.insert(uid.clone());
            continue;
        };

        if head_entry == base_entry {
            continue;
        }

        if head_entry.semantic_state() == base_entry.semantic_state() {
            if head_entry.signatures.len() <= base_entry.signatures.len()
                || !base_entry
                    .signatures
                    .iter()
                    .all(|bs| head_entry.signatures.contains(bs))
            {
                return Err(format!(
                    "entry `{uid}` mutated or stripped committed signatures without incrementing revision"
                ));
            }
            co_signed_uids.insert(uid.clone());
            continue;
        }

        if head_entry.revision <= base_entry.revision
            || head_entry.revision
                > base_entry
                    .revision
                    .saturating_add(MAX_ADR_LIFECYCLE_REVISION_STEP)
        {
            return Err(format!(
                "entry `{uid}` revision transition {} -> {} violates bounded strict monotonicity (+1..=+{MAX_ADR_LIFECYCLE_REVISION_STEP})",
                base_entry.revision, head_entry.revision
            ));
        }

        match (
            parse_canonical_utc_sort_key(&base_entry.updated_at),
            parse_canonical_utc_sort_key(&head_entry.updated_at),
        ) {
            (Some(bk), Some(hk)) if hk >= bk => {}
            _ => {
                return Err(format!(
                    "entry `{uid}` updated_at regressed or failed strict UTC comparison ({} -> {})",
                    base_entry.updated_at, head_entry.updated_at
                ));
            }
        }

        if let Some(ref base_lr) = base_entry.last_reviewed_at {
            let Some(ref head_lr) = head_entry.last_reviewed_at else {
                return Err(format!(
                    "entry `{uid}` erased previously recorded last_reviewed_at `{base_lr}`"
                ));
            };
            match (
                parse_canonical_utc_sort_key(base_lr),
                parse_canonical_utc_sort_key(head_lr),
            ) {
                (Some(bk), Some(hk)) if hk >= bk => {}
                _ => {
                    return Err(format!(
                        "entry `{uid}` backdated last_reviewed_at ({base_lr} -> {head_lr})"
                    ));
                }
            }
        }

        if base_entry.status == AdrLifecycleStatus::Deprecated {
            if head_entry.status != AdrLifecycleStatus::Deprecated
                || head_entry.target_bound_digest != base_entry.target_bound_digest
                || head_entry.revocation_kind != base_entry.revocation_kind
                || head_entry.last_reviewed_at != base_entry.last_reviewed_at
                || head_entry.contest_status != base_entry.contest_status
                || head_entry.contest_reason != base_entry.contest_reason
                || head_entry.reason != base_entry.reason
            {
                return Err(format!(
                    "entry `{uid}` is deprecated and immutable (only superseded_by None -> Some is permitted)"
                ));
            }
            if !(base_entry.superseded_by.is_none() && head_entry.superseded_by.is_some()) {
                return Err(format!(
                    "entry `{uid}` is deprecated and immutable (only superseded_by None -> Some is permitted)"
                ));
            }
        }

        modified_semantic_uids.insert(uid.clone());
    }

    if added_uids.is_empty() && modified_semantic_uids.is_empty() {
        if head.revision != base.revision {
            return Err(format!(
                "ADR lifecycle ledger revision changed ({} -> {}) without semantic entry changes",
                base.revision, head.revision
            ));
        }
        if co_signed_uids.is_empty() {
            return Ok(LedgerTransitionKind::Unchanged);
        }
        return Ok(LedgerTransitionKind::PureCoSign { co_signed_uids });
    }

    if head.revision <= base.revision
        || head.revision > base.revision.saturating_add(MAX_ADR_LIFECYCLE_REVISION_STEP)
    {
        return Err(format!(
            "ADR lifecycle ledger revision transition {} -> {} violates bounded strict monotonicity (+1..=+{MAX_ADR_LIFECYCLE_REVISION_STEP})",
            base.revision, head.revision
        ));
    }

    modified_semantic_uids.extend(co_signed_uids);

    Ok(LedgerTransitionKind::SemanticChange {
        added_uids,
        modified_uids: modified_semantic_uids,
    })
}
