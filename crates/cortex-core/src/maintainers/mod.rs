//! Team ADR maintainer registry (`_genesis/maintainers.toml`) parser, policy evaluator,
//! and `SSHSIG` / deterministic test-ring signature verifier (`D2`, `ADR-0004`).

#![forbid(unsafe_code)]

pub mod parser;
pub mod policy;
pub mod sigs;
pub mod types;

#[cfg(test)]
mod tests;

pub use policy::{globs_overlap, is_malformed_scope_glob, maintainer_scope_covers_target};
pub use sigs::{
    AdrSignedMetadata, adr_frontmatter_bound_digest, canonical_adr_signing_payload,
    canonical_adr_veto_signing_payload, canonical_hitl_reject_signing_payload,
    canonical_rule_pack_v1_1_signing_payload, sign_adr_ssh_keygen, sign_adr_veto_sshsig,
    sign_hitl_reject_sshsig, sign_rule_pack_v1_1_ssh_keygen, verify_adr_signature,
    verify_adr_veto_sshsig, verify_hitl_reject_sshsig, verify_rule_pack_v1_1_sshsig,
};
#[cfg(test)]
pub use sigs::{
    format_test_ring_pubkey, sign_adr_test_ring, sign_adr_veto_test_ring,
    sign_hitl_reject_test_ring, sign_rule_pack_v1_1_test_ring,
};
pub use types::{
    AdrSignatureAuditResult, AdrSignatureEntry, ApprovalPolicy,
    CORTEX_ADR_LIFECYCLE_SSHSIG_NAMESPACE, CORTEX_ADR_VETO_SSHSIG_NAMESPACE,
    CORTEX_HITL_REJECT_SSHSIG_NAMESPACE, CORTEX_SSHSIG_NAMESPACE, DecisionScopeTarget,
    EffectiveApprovalPolicy, GovernanceVerdict, MAX_ADR_SIGNATURES, MAX_APPROVAL_POLICIES,
    MAX_MAINTAINERS_TOML_BYTES, MAX_POLICY_LIST_ITEMS, MAX_SSH_PUBKEY_BLOB_LEN, MaintainerEntry,
    MaintainersRegistry, RULE_PACK_V1_1_SSHSIG_NAMESPACE, SignatureDecision,
    TRUSTED_SSH_KEYGEN_PATHS, UNSATISFIABLE_QUORUM, create_private_sshsig_tmp_dir,
    parse_canonical_ssh_pubkey, resolve_trusted_ssh_keygen_in, trusted_ssh_keygen_command,
    validate_trusted_system_binary,
};
#[cfg(test)]
pub use types::{
    TEST_RING_HITL_REJECT_SIG_PREFIX, TEST_RING_LIFECYCLE_SIG_PREFIX, TEST_RING_PUBKEY_PREFIX,
    TEST_RING_RULE_PACK_V1_1_SIG_PREFIX, TEST_RING_SIG_PREFIX, TEST_RING_VETO_SIG_PREFIX,
};

use sigs::{extract_embedded_signer_id, is_valid_64_hex, verify_sshsig_with_namespace};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

impl MaintainersRegistry {
    /// Load `<workspace_root>/_genesis/maintainers.toml` via `O_NOFOLLOW | O_NONBLOCK`.
    pub fn load_from_workspace_nofollow(workspace_root: &Path) -> io::Result<Option<Self>> {
        Ok(Self::load_from_workspace_nofollow_with_blake3(workspace_root)?.map(|(reg, _)| reg))
    }

    /// Load `<workspace_root>/_genesis/maintainers.toml` via `O_NOFOLLOW | O_NONBLOCK` and return
    /// the parsed registry together with the exact raw-file `BLAKE3` digest from the same read.
    pub fn load_from_workspace_nofollow_with_blake3(
        workspace_root: &Path,
    ) -> io::Result<Option<(Self, [u8; 32])>> {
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
        let raw_digest = *blake3::hash(&buf).as_bytes();
        let text =
            String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let parsed = Self::from_toml_str(&text)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        Ok(Some((parsed, raw_digest)))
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
