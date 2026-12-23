//! Domain-separated `cortex-adr-lifecycle-v1` SSHSIG signing and `ADR-0004` policy verification
//! for `_cortex/adr_lifecycle.json` (`ADR-20261222-9807F7`).

#![forbid(unsafe_code)]

use super::{
    ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION, AdrLifecycleEntry, AdrLifecycleSignature,
    AdrLifecycleStatus, is_valid_lowercase_hex, validate_adr_lifecycle_entry,
};
use crate::ipc_auth::constant_time_eq;
use crate::maintainers::sigs::{sign_payload_ssh_keygen, verify_sshsig_with_namespace};
use crate::maintainers::{
    CORTEX_ADR_LIFECYCLE_SSHSIG_NAMESPACE, DecisionScopeTarget, EffectiveApprovalPolicy,
    GovernanceVerdict, MaintainersRegistry,
};
use std::collections::BTreeSet;
use std::io;
use std::path::Path;

/// Structured verification outcome for a single `_cortex/adr_lifecycle.json` entry.
#[derive(Debug, Clone)]
pub struct AdrLifecycleSigAuditResult {
    pub verified_approvers: BTreeSet<String>,
    pub rejected_signers: Vec<String>,
    pub verdict: GovernanceVerdict,
    pub effective_policy: EffectiveApprovalPolicy,
}

fn push_len_prefixed(out: &mut String, key: &str, val: &str) {
    out.push_str(key);
    out.push('=');
    out.push_str(&val.len().to_string());
    out.push(':');
    out.push_str(val);
    out.push('\n');
}

/// Deterministic, length-prefixed UTF-8 payload signed under SSHSIG namespace
/// `cortex-adr-lifecycle-v1`. Binds immutable `ledger_id`, `uid`, `entry.revision`,
/// `target_bound_digest`, and all lifecycle state fields while excluding `signatures`
/// and outer `ledger.revision` so co-signers append idempotently.
pub fn canonical_adr_lifecycle_signing_payload(
    ledger_id: &str,
    uid: &str,
    entry: &AdrLifecycleEntry,
) -> String {
    let rev_str = entry.revision.to_string();
    let mut out = String::with_capacity(512);
    out.push_str(CORTEX_ADR_LIFECYCLE_SSHSIG_NAMESPACE);
    out.push('\n');
    push_len_prefixed(&mut out, "schema_version", ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION);
    push_len_prefixed(&mut out, "ledger_id", ledger_id.trim());
    push_len_prefixed(&mut out, "uid", uid.trim());
    push_len_prefixed(&mut out, "entry_revision", &rev_str);
    push_len_prefixed(
        &mut out,
        "target_bound_digest",
        &entry.target_bound_digest.trim().to_ascii_lowercase(),
    );
    push_len_prefixed(&mut out, "status", entry.status.as_str());
    push_len_prefixed(
        &mut out,
        "last_reviewed_at",
        entry.last_reviewed_at.as_deref().unwrap_or(""),
    );
    push_len_prefixed(&mut out, "contest_status", entry.contest_status.as_str());
    push_len_prefixed(
        &mut out,
        "contest_reason",
        entry.contest_reason.as_deref().unwrap_or(""),
    );
    push_len_prefixed(
        &mut out,
        "revocation_kind",
        entry.revocation_kind.map(|k| k.as_str()).unwrap_or(""),
    );
    push_len_prefixed(
        &mut out,
        "superseded_by",
        entry.superseded_by.as_deref().unwrap_or(""),
    );
    push_len_prefixed(&mut out, "reason", entry.reason.as_deref().unwrap_or(""));
    push_len_prefixed(&mut out, "updated_at", entry.updated_at.trim());
    out
}

/// Sign an ADR lifecycle ledger entry with an SSH private key under `cortex-adr-lifecycle-v1`.
pub fn sign_adr_lifecycle_sshsig(
    privkey_path: &Path,
    ledger_id: &str,
    uid: &str,
    entry: &AdrLifecycleEntry,
) -> io::Result<String> {
    if !is_valid_lowercase_hex(ledger_id, 32) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid 32-hex ledger_id for cortex-adr-lifecycle-v1 signing",
        ));
    }
    validate_adr_lifecycle_entry(uid, entry)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let payload = canonical_adr_lifecycle_signing_payload(ledger_id, uid, entry);
    sign_payload_ssh_keygen(privkey_path, CORTEX_ADR_LIFECYCLE_SSHSIG_NAMESPACE, &payload)
}

/// Hermetic deterministic keyed-BLAKE3 test-ring signer for `cortex-adr-lifecycle-v1` unit tests.
#[cfg(test)]
pub fn sign_adr_lifecycle_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    ledger_id: &str,
    uid: &str,
    entry: &AdrLifecycleEntry,
) -> String {
    let payload = canonical_adr_lifecycle_signing_payload(ledger_id, uid, entry);
    let mac = blake3::keyed_hash(key, payload.as_bytes());
    format!(
        "{}{}:{}",
        crate::maintainers::TEST_RING_LIFECYCLE_SIG_PREFIX,
        maintainer_id.trim(),
        mac.to_hex()
    )
}

/// Verify a single `cortex-adr-lifecycle-v1` signature against active maintainers in `registry`.
pub fn verify_adr_lifecycle_signature(
    registry: &MaintainersRegistry,
    ledger_id: &str,
    uid: &str,
    entry: &AdrLifecycleEntry,
    raw_sig: &str,
    signer_hint: Option<&str>,
    reference_iso: &str,
) -> Option<String> {
    if !is_valid_lowercase_hex(ledger_id, 32) || validate_adr_lifecycle_entry(uid, entry).is_err() {
        return None;
    }
    let payload = canonical_adr_lifecycle_signing_payload(ledger_id, uid, entry);
    verify_sshsig_with_namespace(
        registry,
        CORTEX_ADR_LIFECYCLE_SSHSIG_NAMESPACE,
        &payload,
        raw_sig,
        signer_hint,
        reference_iso,
        None,
        #[cfg(test)]
        crate::maintainers::TEST_RING_LIFECYCLE_SIG_PREFIX,
    )
}

/// Verify `entry` against `ADR-0004` policy in a single pass, optionally requiring EVERY signature
/// in `entry.signatures \ base_sigs` to cryptographically verify against an active scope-eligible
/// maintainer (defeating garbage signature stuffing without spawning `ssh-keygen` twice).
#[allow(clippy::too_many_arguments)]
pub fn verify_adr_lifecycle_entry_against_policy_with_strict_base(
    registry: &MaintainersRegistry,
    ledger_id: &str,
    uid: &str,
    entry: &AdrLifecycleEntry,
    expected_target_bound_digest: &str,
    target_scope: &DecisionScopeTarget<'_>,
    lock_quorum_floor: usize,
    target_git_vetoers: &BTreeSet<String>,
    reference_iso: &str,
    strict_base_sigs: Option<&[AdrLifecycleSignature]>,
) -> Result<AdrLifecycleSigAuditResult, String> {
    if target_scope.is_constitutional {
        return Err(format!(
            "CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: lifecycle ledger cannot target constitutional decision `{uid}`"
        ));
    }
    if !is_valid_lowercase_hex(ledger_id, 32) {
        return Err("invalid 32-hex ledger_id".to_string());
    }
    validate_adr_lifecycle_entry(uid, entry)?;
    let expected_clean = expected_target_bound_digest.trim().to_ascii_lowercase();
    if !is_valid_lowercase_hex(&expected_clean, 64)
        || !constant_time_eq(
            entry.target_bound_digest.as_bytes(),
            expected_clean.as_bytes(),
        )
    {
        return Err(format!(
            "ADR_LIFECYCLE_DIGEST_MISMATCH: entry `{uid}` target_bound_digest does not match target ADR bound digest"
        ));
    }

    let effective_policy =
        registry.evaluate_effective_policy(target_scope, lock_quorum_floor, reference_iso);
    let payload = canonical_adr_lifecycle_signing_payload(ledger_id, uid, entry);
    let mut verified_approvers = BTreeSet::new();
    let mut rejected_signers = Vec::new();

    for sig in &entry.signatures {
        let is_newly_appended = strict_base_sigs.is_some_and(|base| !base.contains(sig));
        if !effective_policy.eligible_maintainer_ids.contains(&sig.signer) {
            if is_newly_appended {
                return Err(format!(
                    "newly appended signature on `{uid}` from `{}` is not an active scope-eligible maintainer",
                    sig.signer
                ));
            }
            rejected_signers.push(sig.signer.clone());
            continue;
        }
        if let Some(verified_id) = verify_sshsig_with_namespace(
            registry,
            CORTEX_ADR_LIFECYCLE_SSHSIG_NAMESPACE,
            &payload,
            &sig.sig,
            Some(&sig.signer),
            reference_iso,
            Some(&effective_policy.eligible_maintainer_ids),
            #[cfg(test)]
            crate::maintainers::TEST_RING_LIFECYCLE_SIG_PREFIX,
        ) {
            verified_approvers.insert(verified_id);
        } else {
            if is_newly_appended {
                return Err(format!(
                    "newly appended signature on `{uid}` from `{}` failed cortex-adr-lifecycle-v1 cryptographic verification",
                    sig.signer
                ));
            }
            rejected_signers.push(sig.signer.clone());
        }
    }

    let approvers_vec: Vec<String> = verified_approvers.iter().cloned().collect();
    let active_vetoers_vec: Vec<String> = match entry.status {
        AdrLifecycleStatus::Active => target_git_vetoers.iter().cloned().collect(),
        AdrLifecycleStatus::Deprecated => Vec::new(),
    };
    let verdict = registry.evaluate_decision_signatures(
        target_scope,
        lock_quorum_floor,
        reference_iso,
        &approvers_vec,
        &active_vetoers_vec,
    );

    Ok(AdrLifecycleSigAuditResult {
        verified_approvers,
        rejected_signers,
        verdict,
        effective_policy,
    })
}

/// Verify an ADR lifecycle entry's `cortex-adr-lifecycle-v1` signatures against `ADR-0004` policy.
#[allow(clippy::too_many_arguments)]
pub fn verify_adr_lifecycle_entry_against_policy(
    registry: &MaintainersRegistry,
    ledger_id: &str,
    uid: &str,
    entry: &AdrLifecycleEntry,
    expected_target_bound_digest: &str,
    target_scope: &DecisionScopeTarget<'_>,
    lock_quorum_floor: usize,
    target_git_vetoers: &BTreeSet<String>,
    reference_iso: &str,
) -> Result<AdrLifecycleSigAuditResult, String> {
    verify_adr_lifecycle_entry_against_policy_with_strict_base(
        registry,
        ledger_id,
        uid,
        entry,
        expected_target_bound_digest,
        target_scope,
        lock_quorum_floor,
        target_git_vetoers,
        reference_iso,
        None,
    )
}

/// Verify that EVERY newly appended signature in `head_entry.signatures \ base_sigs` verifies
/// cryptographically against an active, scope-eligible maintainer (defeating garbage signature
/// stuffing on pure `--co-sign` or modified entries while tolerating historical rotated keys from
/// `base_sigs`).
#[allow(clippy::too_many_arguments)]
pub fn verify_newly_appended_lifecycle_signatures(
    registry: &MaintainersRegistry,
    ledger_id: &str,
    uid: &str,
    head_entry: &AdrLifecycleEntry,
    base_sigs: &[AdrLifecycleSignature],
    target_scope: &DecisionScopeTarget<'_>,
    lock_quorum_floor: usize,
    reference_iso: &str,
) -> Result<usize, String> {
    let effective_policy =
        registry.evaluate_effective_policy(target_scope, lock_quorum_floor, reference_iso);
    let payload = canonical_adr_lifecycle_signing_payload(ledger_id, uid, head_entry);
    let mut newly_verified = 0usize;

    for sig in &head_entry.signatures {
        if base_sigs.contains(sig) {
            continue;
        }
        if !effective_policy.eligible_maintainer_ids.contains(&sig.signer) {
            return Err(format!(
                "newly appended signature on `{uid}` from `{}` is not an active scope-eligible maintainer",
                sig.signer
            ));
        }
        let ok = verify_sshsig_with_namespace(
            registry,
            CORTEX_ADR_LIFECYCLE_SSHSIG_NAMESPACE,
            &payload,
            &sig.sig,
            Some(&sig.signer),
            reference_iso,
            Some(&effective_policy.eligible_maintainer_ids),
            #[cfg(test)]
            crate::maintainers::TEST_RING_LIFECYCLE_SIG_PREFIX,
        )
        .is_some();
        if !ok {
            return Err(format!(
                "newly appended signature on `{uid}` from `{}` failed cortex-adr-lifecycle-v1 cryptographic verification",
                sig.signer
            ));
        }
        newly_verified += 1;
    }

    Ok(newly_verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr_lifecycle::{AdrContestStatus, AdrRevocationKind};
    use crate::maintainers::{format_test_ring_pubkey, sign_adr_test_ring};

    fn test_registry(alice_k: &[u8; 32], bob_k: &[u8; 32]) -> MaintainersRegistry {
        let toml = format!(
            "\
quorum_two_way_door = 1
quorum_one_way_door = 2

[[maintainers]]
id = \"alice\"
role = \"security\"
scopes = [\"crates/auth/**\"]
pubkey = \"{}\"

[[maintainers]]
id = \"bob\"
role = \"architect\"
scopes = [\"**\"]
pubkey = \"{}\"

[[approval_policies]]
name = \"auth-sec\"
path_globs = [\"crates/auth/**\"]
min_quorum = 2
veto_roles = [\"security\"]
",
            format_test_ring_pubkey(alice_k),
            format_test_ring_pubkey(bob_k),
        );
        MaintainersRegistry::from_toml_str(&toml).expect("valid maintainers")
    }

    #[test]
    fn lifecycle_sig_enforces_namespace_ledger_id_quorum_and_veto_by_status() {
        let alice_k = [11u8; 32];
        let bob_k = [22u8; 32];
        let reg = test_registry(&alice_k, &bob_k);
        let ledger_id = "0123456789abcdef0123456789abcdef";
        let other_ledger_id = "fedcba9876543210fedcba9876543210";
        let bound = "a".repeat(64);
        let scope = DecisionScopeTarget {
            path_globs: &["crates/auth/src/lib.rs".to_string()],
            risk_tags: &[],
            is_high_risk: true,
            is_constitutional: false,
        };

        let mut entry = AdrLifecycleEntry {
            revision: 1,
            status: AdrLifecycleStatus::Deprecated,
            target_bound_digest: bound.clone(),
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::VetoedSecurity),
            superseded_by: None,
            reason: Some("vetoed".to_string()),
            updated_at: "2026-12-22T10:00:00Z".to_string(),
            signatures: Vec::new(),
        };
        let s_alice = sign_adr_lifecycle_test_ring("alice", &alice_k, ledger_id, "ADR-0001", &entry);
        let s_bob = sign_adr_lifecycle_test_ring("bob", &bob_k, ledger_id, "ADR-0001", &entry);
        entry.signatures.push(AdrLifecycleSignature {
            signer: "alice".to_string(),
            sig: s_alice,
            signed_at: Some("2026-12-22T10:00:00Z".to_string()),
        });
        entry.signatures.push(AdrLifecycleSignature {
            signer: "bob".to_string(),
            sig: s_bob,
            signed_at: Some("2026-12-22T10:01:00Z".to_string()),
        });

        // Vetoed target ADR CAN be deprecated with vetoed_security when quorum passes.
        let vetoers = BTreeSet::from(["alice".to_string()]);
        let res = verify_adr_lifecycle_entry_against_policy(
            &reg,
            ledger_id,
            "ADR-0001",
            &entry,
            &bound,
            &scope,
            1,
            &vetoers,
            "2026-12-22T12:00:00Z",
        )
        .unwrap();
        assert!(res.verdict.is_approved());

        // Cross-repo replay under a different ledger_id fails closed.
        let replay = verify_adr_lifecycle_entry_against_policy(
            &reg,
            other_ledger_id,
            "ADR-0001",
            &entry,
            &bound,
            &scope,
            1,
            &BTreeSet::new(),
            "2026-12-22T12:00:00Z",
        )
        .unwrap();
        assert!(!replay.verdict.is_approved());

        // Cross-namespace signature (`cortex-adr-v1`) fails closed.
        let mut wrong_ns = entry.clone();
        wrong_ns.signatures[0].sig = sign_adr_test_ring("alice", &alice_k, "ADR-0001", &bound);
        assert!(verify_adr_lifecycle_signature(
            &reg,
            ledger_id,
            "ADR-0001",
            &wrong_ns,
            &wrong_ns.signatures[0].sig,
            Some("alice"),
            "2026-12-22T12:00:00Z",
        )
        .is_none());

        // Active entry targeting a vetoed ADR MUST be blocked by vetoers.
        let mut active_entry = AdrLifecycleEntry {
            revision: 1,
            status: AdrLifecycleStatus::Active,
            target_bound_digest: bound.clone(),
            last_reviewed_at: Some("2026-12-22T10:00:00Z".to_string()),
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: None,
            superseded_by: None,
            reason: None,
            updated_at: "2026-12-22T10:00:00Z".to_string(),
            signatures: Vec::new(),
        };
        active_entry.signatures.push(AdrLifecycleSignature {
            signer: "alice".to_string(),
            sig: sign_adr_lifecycle_test_ring("alice", &alice_k, ledger_id, "ADR-0001", &active_entry),
            signed_at: None,
        });
        active_entry.signatures.push(AdrLifecycleSignature {
            signer: "bob".to_string(),
            sig: sign_adr_lifecycle_test_ring("bob", &bob_k, ledger_id, "ADR-0001", &active_entry),
            signed_at: None,
        });
        let vetoed_res = verify_adr_lifecycle_entry_against_policy(
            &reg,
            ledger_id,
            "ADR-0001",
            &active_entry,
            &bound,
            &scope,
            1,
            &vetoers,
            "2026-12-22T12:00:00Z",
        )
        .unwrap();
        assert!(vetoed_res.verdict.is_vetoed());
    }
}
