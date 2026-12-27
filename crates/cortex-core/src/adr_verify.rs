//! Pure read-only cryptographic verification for stamped Markdown ADRs.
//!
//! Shared across local workspace linting, static portal rendering, stateless offline recall,
//! Git lifecycle ledger checks, and CI SARIF attribution so body-hash matching, frontmatter
//! digest binding, solo-mode epistemic guards, and maintainer quorum/veto checks share a
//! single authoritative implementation.

#![forbid(unsafe_code)]

use crate::adr_frontmatter_lint::has_any_epistemic_frontmatter_field;
use crate::ipc_auth::constant_time_eq;
use crate::maintainers::{
    DecisionScopeTarget, GovernanceVerdict, MaintainersRegistry,
    verify_adr_signatures_against_policy,
};
use crate::md_sync::{
    MarkdownFrontmatter, adr_frontmatter_signing_digest, raw_body_after_frontmatter,
};
use crate::path_globs::extract_path_globs_from_text;
use crate::policy_ratchet::{PolicyLockfile, effective_quorum_floor};
use crate::schema::{EpistemicStatus, NodeType, Reversibility};
use std::fmt;

/// Verification policy context for evaluating stamped Markdown ADRs.
pub struct StampedAdrVerifyContext<'a> {
    pub maintainers: Option<&'a MaintainersRegistry>,
    pub policy_lock: Option<&'a PolicyLockfile>,
    pub now_iso: &'a str,
}

/// Verified body BLAKE3 stamp and frontmatter binding digest for a Markdown ADR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAdrStamp {
    pub body_stamp_lower: String,
    pub bound_digest: String,
    pub has_explicit_bound_digest: bool,
}

/// Pure digest-level failure modes for stamped Markdown ADRs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdrStampDigestError {
    ConflictingStamps,
    MissingStamp,
    BoundWithoutStamp,
    InvalidStampFormat,
    BodyHashMismatch,
    InvalidBoundFormat,
    BoundDigestMismatch,
}

impl fmt::Display for AdrStampDigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingStamps => {
                f.write_str("conflicting `stamped_blake3` and `cortex_stamp` digests")
            }
            Self::MissingStamp => {
                f.write_str("`HUMAN_VERIFIED` ADR is missing `stamped_blake3` / `cortex_stamp`")
            }
            Self::BoundWithoutStamp => f.write_str(
                "`cortex_bound_blake3` is present without `stamped_blake3` / `cortex_stamp`",
            ),
            Self::InvalidStampFormat => {
                f.write_str("`stamped_blake3` is not a valid 64-hex BLAKE3 digest")
            }
            Self::BodyHashMismatch => {
                f.write_str("`stamped_blake3` does not match ADR body content")
            }
            Self::InvalidBoundFormat => {
                f.write_str("`cortex_bound_blake3` is not a valid 64-hex BLAKE3 digest")
            }
            Self::BoundDigestMismatch => {
                f.write_str("`cortex_bound_blake3` does not match bound frontmatter metadata")
            }
        }
    }
}

/// Structured denial reason returned by [`verify_stamped_adr_readonly`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StampedAdrDenyReason {
    Digest(AdrStampDigestError),
    SoloUnboundedEpistemicFrontmatter,
    SoloQuorumExceedsOne { required_quorum: usize },
    SoloUnexpectedSignature,
    NoActiveMaintainers,
    UnsignedWithMaintainers,
    PolicyDenied { detail: String },
}

impl fmt::Display for StampedAdrDenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Digest(err) => err.fmt(f),
            Self::SoloUnboundedEpistemicFrontmatter => f.write_str(
                "`HUMAN_VERIFIED` ADR declaring epistemic frontmatter fields requires verified `cortex_bound_blake3`",
            ),
            Self::SoloQuorumExceedsOne { required_quorum } => write!(
                f,
                "`policy.lock.json` requires quorum >= {required_quorum} without `_genesis/maintainers.toml`"
            ),
            Self::SoloUnexpectedSignature => f.write_str(
                "ADR carries `cortex_sig`/`cortex_sigs` without `_genesis/maintainers.toml` to verify them",
            ),
            Self::NoActiveMaintainers => f.write_str(
                "`_genesis/maintainers.toml` has no active maintainers at current timestamp",
            ),
            Self::UnsignedWithMaintainers => f.write_str(
                "`HUMAN_VERIFIED` ADR is unsigned while `_genesis/maintainers.toml` is active",
            ),
            Self::PolicyDenied { detail } => {
                write!(f, "maintainer signature policy rejected sealed ADR: {detail}")
            }
        }
    }
}

/// Full outcome of verifying a stamped Markdown ADR against digest and maintainer policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StampedAdrVerificationOutcome {
    Approved {
        stamp: VerifiedAdrStamp,
        verified_approvers: Vec<String>,
        verified_vetoers: Vec<String>,
        required_quorum: usize,
        path_globs: Vec<String>,
        is_high_risk: bool,
        is_constitutional: bool,
    },
    Vetoed {
        stamp: VerifiedAdrStamp,
        verified_approvers: Vec<String>,
        verified_vetoers: Vec<String>,
        required_quorum: usize,
        path_globs: Vec<String>,
        is_high_risk: bool,
        is_constitutional: bool,
    },
    /// Solo workspace (`maintainers == None`, `lock_quorum_floor <= 1`, no signatures,
    /// no tampered stamp, and no unbounded epistemic frontmatter).
    UnverifiedSolo {
        stamp: Option<VerifiedAdrStamp>,
        path_globs: Vec<String>,
        is_high_risk: bool,
        is_constitutional: bool,
    },
    Denied {
        /// Preserved when body and bound digests verify cleanly prior to a policy/quorum
        /// rejection so callers can still match already-deprecated lifecycle ledger entries.
        verified_stamp: Option<VerifiedAdrStamp>,
        path_globs: Vec<String>,
        is_high_risk: bool,
        is_constitutional: bool,
        reason: StampedAdrDenyReason,
    },
}

/// Return `true` iff `s` consists of exactly 64 ASCII hexadecimal characters.
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Resolve scope `path_globs` from parsed frontmatter, falling back to raw YAML extraction when
/// the structured list is empty.
pub fn resolve_adr_scope_path_globs(
    fm: &MarkdownFrontmatter,
    raw_frontmatter_yaml: Option<&str>,
) -> Vec<String> {
    if !fm.path_globs.is_empty() {
        fm.path_globs.clone()
    } else {
        raw_frontmatter_yaml
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    }
}

fn verify_body_blake3_variants(raw_md: &str, parsed_body: &str, expected_lower: &str) -> bool {
    let raw_body = raw_body_after_frontmatter(raw_md);
    let trimmed_start = raw_body.trim_start_matches(['\r', '\n']);
    let trimmed_nl = trimmed_start.trim_end_matches(['\r', '\n']);
    let variants = [trimmed_start, trimmed_nl, parsed_body.trim()];
    variants.iter().any(|candidate| {
        let actual = blake3::hash(candidate.as_bytes()).to_hex().to_string();
        constant_time_eq(actual.as_bytes(), expected_lower.as_bytes())
    })
}

/// Verify an ADR's body BLAKE3 stamp (`stamped_blake3`/`cortex_stamp`) across all 3 canonical
/// newline variants and validate optional `cortex_bound_blake3` in constant time.
pub fn verify_adr_stamp_and_bound(
    raw_md: &str,
    parsed_body: &str,
    fm: &MarkdownFrontmatter,
) -> Result<VerifiedAdrStamp, AdrStampDigestError> {
    let sb = fm
        .stamped_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cs = fm
        .cortex_stamp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (sb, cs)
        && !constant_time_eq(
            a.to_ascii_lowercase().as_bytes(),
            b.to_ascii_lowercase().as_bytes(),
        )
    {
        return Err(AdrStampDigestError::ConflictingStamps);
    }

    let claimed_bound_opt = fm
        .cortex_bound_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(stamp_raw) = sb.or(cs) else {
        return Err(if claimed_bound_opt.is_some() {
            AdrStampDigestError::BoundWithoutStamp
        } else {
            AdrStampDigestError::MissingStamp
        });
    };
    if !is_hex64(stamp_raw) {
        return Err(AdrStampDigestError::InvalidStampFormat);
    }
    let stamp_lower = stamp_raw.to_ascii_lowercase();
    if !verify_body_blake3_variants(raw_md, parsed_body, &stamp_lower) {
        return Err(AdrStampDigestError::BodyHashMismatch);
    }

    let bound_digest = adr_frontmatter_signing_digest(fm, &stamp_lower);
    let has_explicit_bound_digest = if let Some(claimed_bound) = claimed_bound_opt {
        if !is_hex64(claimed_bound) {
            return Err(AdrStampDigestError::InvalidBoundFormat);
        }
        let claimed_lower = claimed_bound.to_ascii_lowercase();
        if !constant_time_eq(claimed_lower.as_bytes(), bound_digest.as_bytes()) {
            return Err(AdrStampDigestError::BoundDigestMismatch);
        }
        true
    } else {
        false
    };

    Ok(VerifiedAdrStamp {
        body_stamp_lower: stamp_lower,
        bound_digest,
        has_explicit_bound_digest,
    })
}

fn evaluate_solo_stamped_adr_policy(
    fm: &MarkdownFrontmatter,
    verified_stamp_opt: Option<VerifiedAdrStamp>,
    path_globs: Vec<String>,
    is_high_risk: bool,
    is_constitutional: bool,
    lock_quorum_floor: usize,
    has_any_sig: bool,
) -> StampedAdrVerificationOutcome {
    if lock_quorum_floor > 1 {
        return StampedAdrVerificationOutcome::Denied {
            verified_stamp: verified_stamp_opt,
            path_globs,
            is_high_risk,
            is_constitutional,
            reason: StampedAdrDenyReason::SoloQuorumExceedsOne {
                required_quorum: lock_quorum_floor,
            },
        };
    }
    if has_any_sig {
        return StampedAdrVerificationOutcome::Denied {
            verified_stamp: verified_stamp_opt,
            path_globs,
            is_high_risk,
            is_constitutional,
            reason: StampedAdrDenyReason::SoloUnexpectedSignature,
        };
    }
    if has_any_epistemic_frontmatter_field(fm)
        && !verified_stamp_opt
            .as_ref()
            .is_some_and(|s| s.has_explicit_bound_digest)
    {
        return StampedAdrVerificationOutcome::Denied {
            verified_stamp: verified_stamp_opt,
            path_globs,
            is_high_risk,
            is_constitutional,
            reason: StampedAdrDenyReason::SoloUnboundedEpistemicFrontmatter,
        };
    }
    StampedAdrVerificationOutcome::UnverifiedSolo {
        stamp: verified_stamp_opt,
        path_globs,
        is_high_risk,
        is_constitutional,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_team_stamped_adr_policy(
    reg: &MaintainersRegistry,
    uid: &str,
    fm: &MarkdownFrontmatter,
    stamp: VerifiedAdrStamp,
    path_globs: Vec<String>,
    is_high_risk: bool,
    is_constitutional: bool,
    lock_quorum_floor: usize,
    has_any_sig: bool,
    now_iso: &str,
) -> StampedAdrVerificationOutcome {
    if reg.active_count(now_iso) == 0 {
        return StampedAdrVerificationOutcome::Denied {
            verified_stamp: Some(stamp),
            path_globs,
            is_high_risk,
            is_constitutional,
            reason: StampedAdrDenyReason::NoActiveMaintainers,
        };
    }
    if !has_any_sig {
        return StampedAdrVerificationOutcome::Denied {
            verified_stamp: Some(stamp),
            path_globs,
            is_high_risk,
            is_constitutional,
            reason: StampedAdrDenyReason::UnsignedWithMaintainers,
        };
    }

    let target = DecisionScopeTarget {
        path_globs: &path_globs,
        risk_tags: &fm.risk_tags,
        is_high_risk,
        is_constitutional,
    };
    let audit = verify_adr_signatures_against_policy(
        reg,
        uid,
        &stamp.bound_digest,
        fm.cortex_sig.as_deref(),
        fm.cortex_signer.as_deref(),
        &fm.cortex_sigs,
        &target,
        lock_quorum_floor,
        now_iso,
    );
    let vetoers_all: Vec<String> = audit.verified_vetoers.into_iter().collect();
    match audit.verdict {
        GovernanceVerdict::Approved {
            effective_policy,
            verified_approvers,
        } => StampedAdrVerificationOutcome::Approved {
            stamp,
            verified_approvers: verified_approvers.into_iter().collect(),
            verified_vetoers: vetoers_all,
            required_quorum: effective_policy.effective_min_quorum,
            path_globs,
            is_high_risk,
            is_constitutional,
        },
        GovernanceVerdict::Vetoed {
            effective_policy,
            verified_approvers,
            verified_vetoers,
            ..
        } => StampedAdrVerificationOutcome::Vetoed {
            stamp,
            verified_approvers: verified_approvers.into_iter().collect(),
            verified_vetoers: verified_vetoers.into_iter().collect(),
            required_quorum: effective_policy.effective_min_quorum,
            path_globs,
            is_high_risk,
            is_constitutional,
        },
        verdict @ GovernanceVerdict::Denied { .. } => StampedAdrVerificationOutcome::Denied {
            verified_stamp: Some(stamp),
            path_globs,
            is_high_risk,
            is_constitutional,
            reason: StampedAdrDenyReason::PolicyDenied {
                detail: format!("{verdict:?}"),
            },
        },
    }
}

/// Evaluate solo/team cryptographic signature policy for an ADR whose body stamp and optional
/// bound digest have already been checked via [`verify_adr_stamp_and_bound`].
pub fn verify_stamped_adr_policy_with_stamp(
    uid: &str,
    raw_frontmatter_yaml: Option<&str>,
    fm: &MarkdownFrontmatter,
    stamp_res: Result<VerifiedAdrStamp, AdrStampDigestError>,
    ctx: &StampedAdrVerifyContext<'_>,
) -> StampedAdrVerificationOutcome {
    let path_globs = resolve_adr_scope_path_globs(fm, raw_frontmatter_yaml);
    let is_constitutional = fm.epistemic_status == Some(EpistemicStatus::Constitutional)
        || fm.node_type == Some(NodeType::Axiom)
        || fm
            .risk_tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case("constitutional"));
    let is_high_risk = fm.reversibility.unwrap_or(Reversibility::OneWayDoor)
        == Reversibility::OneWayDoor
        || is_constitutional;
    let lock_quorum_floor = ctx
        .policy_lock
        .map(|lock| effective_quorum_floor(&lock.effective_controls, is_high_risk))
        .unwrap_or(1);
    let has_any_sig = fm
        .cortex_sig
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !fm.cortex_sigs.is_empty();

    let verified_stamp_opt = match stamp_res {
        Ok(stamp) => Some(stamp),
        Err(AdrStampDigestError::MissingStamp) if ctx.maintainers.is_none() => None,
        Err(err) => {
            return StampedAdrVerificationOutcome::Denied {
                verified_stamp: None,
                path_globs,
                is_high_risk,
                is_constitutional,
                reason: StampedAdrDenyReason::Digest(err),
            };
        }
    };

    let Some(reg) = ctx.maintainers else {
        return evaluate_solo_stamped_adr_policy(
            fm,
            verified_stamp_opt,
            path_globs,
            is_high_risk,
            is_constitutional,
            lock_quorum_floor,
            has_any_sig,
        );
    };

    let Some(stamp) = verified_stamp_opt else {
        return StampedAdrVerificationOutcome::Denied {
            verified_stamp: None,
            path_globs,
            is_high_risk,
            is_constitutional,
            reason: StampedAdrDenyReason::Digest(AdrStampDigestError::MissingStamp),
        };
    };

    evaluate_team_stamped_adr_policy(
        reg,
        uid,
        fm,
        stamp,
        path_globs,
        is_high_risk,
        is_constitutional,
        lock_quorum_floor,
        has_any_sig,
        ctx.now_iso,
    )
}

/// Perform full pure read-only cryptographic verification of a stamped Markdown ADR (body BLAKE3
/// stamp, optional `cortex_bound_blake3`, solo epistemic/quorum/signature guards, and team
/// maintainer quorum/veto evaluation).
pub fn verify_stamped_adr_readonly(
    raw_md: &str,
    uid: &str,
    parsed_body: &str,
    raw_frontmatter_yaml: Option<&str>,
    fm: &MarkdownFrontmatter,
    ctx: &StampedAdrVerifyContext<'_>,
) -> StampedAdrVerificationOutcome {
    let stamp_res = verify_adr_stamp_and_bound(raw_md, parsed_body, fm);
    verify_stamped_adr_policy_with_stamp(uid, raw_frontmatter_yaml, fm, stamp_res, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintainers::{
        ApprovalPolicy, MaintainerEntry, MaintainersRegistry, format_test_ring_pubkey,
        sign_adr_test_ring, sign_adr_veto_test_ring,
    };
    use crate::md_sync::parse_markdown_adr;
    use crate::policy_ratchet::{PolicyControls, PolicyLockfile};
    use std::collections::{BTreeMap, BTreeSet};

    fn solo_ctx() -> StampedAdrVerifyContext<'static> {
        StampedAdrVerifyContext {
            maintainers: None,
            policy_lock: None,
            now_iso: "2026-12-27T00:00:00Z",
        }
    }

    #[test]
    fn verify_stamp_and_bound_handles_variants_conflicts_and_bound_without_stamp() {
        let body = "# ADR-100: Test\n\n## Decision\nAlways verify stamps.\n";
        let stamp = blake3::hash(body.as_bytes()).to_hex().to_string();
        let fm = MarkdownFrontmatter {
            uid: Some("ADR-100".into()),
            epistemic_status: Some(EpistemicStatus::HumanVerified),
            reversibility: Some(Reversibility::OneWayDoor),
            ..Default::default()
        };
        let bound = adr_frontmatter_signing_digest(&fm, &stamp);

        // Supports `...` YAML frontmatter terminator as well as `---`.
        let raw_dots = format!(
            "---\nuid: ADR-100\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\n...\n\n{body}"
        );
        let parsed = parse_markdown_adr(&raw_dots).expect("parse");
        let verified = verify_adr_stamp_and_bound(&raw_dots, &parsed.body, &parsed.frontmatter)
            .expect("valid stamp");
        assert_eq!(verified.body_stamp_lower, stamp);
        assert_eq!(verified.bound_digest, bound);
        assert!(verified.has_explicit_bound_digest);

        // Conflicting stamped_blake3 vs cortex_stamp fails closed.
        let mut conflict_fm = parsed.frontmatter.clone();
        conflict_fm.cortex_stamp = Some("a".repeat(64));
        assert_eq!(
            verify_adr_stamp_and_bound(&raw_dots, &parsed.body, &conflict_fm),
            Err(AdrStampDigestError::ConflictingStamps)
        );

        // cortex_bound_blake3 without stamp fails closed as BoundWithoutStamp.
        let mut bound_only_fm = parsed.frontmatter.clone();
        bound_only_fm.stamped_blake3 = None;
        bound_only_fm.cortex_stamp = None;
        assert_eq!(
            verify_adr_stamp_and_bound(&raw_dots, &parsed.body, &bound_only_fm),
            Err(AdrStampDigestError::BoundWithoutStamp)
        );

        // Tampered body fails closed as BodyHashMismatch.
        let tampered_raw = format!("{raw_dots}\nTampered!\n");
        let tampered_parsed = parse_markdown_adr(&tampered_raw).expect("parse");
        assert_eq!(
            verify_adr_stamp_and_bound(
                &tampered_raw,
                &tampered_parsed.body,
                &tampered_parsed.frontmatter
            ),
            Err(AdrStampDigestError::BodyHashMismatch)
        );
    }

    #[test]
    fn verify_stamped_adr_readonly_enforces_solo_and_team_invariants() {
        let body = "# ADR-200: Shared Verifier\n\n## Decision\nUse one verifier.\n";
        let stamp = blake3::hash(body.as_bytes()).to_hex().to_string();
        let raw_epistemic_unbound = format!(
            "---\nuid: ADR-200\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\ndepends_on: [\"ADR-0001\"]\nstamped_blake3: {stamp}\n---\n\n{body}"
        );
        let parsed_eu = parse_markdown_adr(&raw_epistemic_unbound).expect("parse");
        let out_eu = verify_stamped_adr_readonly(
            &raw_epistemic_unbound,
            "ADR-200",
            &parsed_eu.body,
            parsed_eu.raw_frontmatter_yaml.as_deref(),
            &parsed_eu.frontmatter,
            &solo_ctx(),
        );
        assert!(matches!(
            out_eu,
            StampedAdrVerificationOutcome::Denied {
                verified_stamp: Some(_),
                reason: StampedAdrDenyReason::SoloUnboundedEpistemicFrontmatter,
                ..
            }
        ));

        // Solo mode with quorum > 1 fails closed while preserving verified_stamp.
        let mut controls = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
        controls.quorum_one_way_door = 2;
        let lock = PolicyLockfile {
            schema_version: "1.3".into(),
            effective_controls: controls,
            hierarchy: vec!["repo:test".into()],
            constitution_blake3: None,
            rules_blake3: BTreeMap::new(),
            maintainers_blake3: None,
            packs_blake3: BTreeMap::new(),
            parent_controls_floor: None,
            lock_blake3: "0".repeat(64),
        };
        let raw_solo = format!(
            "---\nuid: ADR-200\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nstamped_blake3: {stamp}\n---\n\n{body}"
        );
        let parsed_solo = parse_markdown_adr(&raw_solo).expect("parse");
        let out_q2 = verify_stamped_adr_readonly(
            &raw_solo,
            "ADR-200",
            &parsed_solo.body,
            parsed_solo.raw_frontmatter_yaml.as_deref(),
            &parsed_solo.frontmatter,
            &StampedAdrVerifyContext {
                maintainers: None,
                policy_lock: Some(&lock),
                now_iso: "2026-12-27T00:00:00Z",
            },
        );
        assert!(matches!(
            out_q2,
            StampedAdrVerificationOutcome::Denied {
                verified_stamp: Some(_),
                reason: StampedAdrDenyReason::SoloQuorumExceedsOne { required_quorum: 2 },
                ..
            }
        ));

        // Team mode approval, veto, and rotated-signer denial preserving verified_stamp.
        let alice_key = [0x33u8; 32];
        let reg = MaintainersRegistry {
            quorum_two_way_door: Some(1),
            quorum_one_way_door: Some(1),
            maintainers: vec![MaintainerEntry {
                id: "alice".into(),
                name: "Alice".into(),
                role: "architect".into(),
                pubkey: format_test_ring_pubkey(&alice_key),
                scopes: vec!["**".into()],
                revoked_after: None,
            }],
            approval_policies: vec![ApprovalPolicy {
                name: "global-veto".into(),
                veto_roles: vec!["architect".into()],
                ..Default::default()
            }],
        };
        let team_ctx = StampedAdrVerifyContext {
            maintainers: Some(&reg),
            policy_lock: None,
            now_iso: "2026-12-27T00:00:00Z",
        };
        let bound = adr_frontmatter_signing_digest(&parsed_solo.frontmatter, &stamp);
        let sig = sign_adr_test_ring("alice", &alice_key, "ADR-200", &bound);
        let raw_approved = format!(
            "---\nuid: ADR-200\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\ncortex_sigs:\n  - signer: alice\n    decision: approve\n    sig: \"{sig}\"\n---\n\n{body}"
        );
        let parsed_app = parse_markdown_adr(&raw_approved).expect("parse");
        assert!(matches!(
            verify_stamped_adr_readonly(
                &raw_approved,
                "ADR-200",
                &parsed_app.body,
                parsed_app.raw_frontmatter_yaml.as_deref(),
                &parsed_app.frontmatter,
                &team_ctx,
            ),
            StampedAdrVerificationOutcome::Approved {
                required_quorum: 1,
                ..
            }
        ));

        let veto = sign_adr_veto_test_ring("alice", &alice_key, "ADR-200", &bound);
        let raw_vetoed = format!(
            "---\nuid: ADR-200\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\ncortex_sigs:\n  - signer: alice\n    decision: approve\n    sig: \"{sig}\"\n  - signer: alice\n    decision: veto\n    sig: \"{veto}\"\n---\n\n{body}"
        );
        let parsed_veto = parse_markdown_adr(&raw_vetoed).expect("parse");
        assert!(matches!(
            verify_stamped_adr_readonly(
                &raw_vetoed,
                "ADR-200",
                &parsed_veto.body,
                parsed_veto.raw_frontmatter_yaml.as_deref(),
                &parsed_veto.frontmatter,
                &team_ctx,
            ),
            StampedAdrVerificationOutcome::Vetoed { .. }
        ));

        let mut revoked_reg = reg;
        revoked_reg.maintainers[0].revoked_after = Some("2026-01-01T00:00:00Z".into());
        let out_revoked = verify_stamped_adr_readonly(
            &raw_approved,
            "ADR-200",
            &parsed_app.body,
            parsed_app.raw_frontmatter_yaml.as_deref(),
            &parsed_app.frontmatter,
            &StampedAdrVerifyContext {
                maintainers: Some(&revoked_reg),
                policy_lock: None,
                now_iso: "2026-12-27T00:00:00Z",
            },
        );
        assert!(matches!(
            out_revoked,
            StampedAdrVerificationOutcome::Denied {
                verified_stamp: Some(_),
                reason: StampedAdrDenyReason::NoActiveMaintainers,
                ..
            }
        ));
    }
}
