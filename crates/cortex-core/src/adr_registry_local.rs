//! Cryptographically verified local workspace ADR linter for sealed `docs/adr/` files.
//!
//! External and untrusted ADRs (`_cortex/decisions/`, rule-pack imports, and arbitrary paths)
//! continue using [`crate::adr_registry::lint_adr_markdown`] (strictly `PROVISIONAL`-only).
//! Local workspace ADRs inside a verified `docs/adr/` directory may hold `HUMAN_VERIFIED` status
//! only when their body BLAKE3 stamp, optional frontmatter binding digest, and (when
//! `_genesis/maintainers.toml` is present) domain-scoped maintainer signatures all verify.

#![forbid(unsafe_code)]

use crate::adr_frontmatter_lint::{
    collect_adr_hygiene_warnings, has_any_epistemic_frontmatter_field,
    validate_epistemic_frontmatter_invariants,
};
use crate::adr_registry::{
    AdrLintFinding, AdrLintReport, AdrLintSeverity, MAX_ADR_FILE_BYTES, PROMPT_INJECTION_PATTERNS,
    is_forbidden_bidi_or_zw_char, is_valid_adr_uid,
};
use crate::ipc_auth::constant_time_eq;
use crate::maintainers::{
    DecisionScopeTarget, MaintainersRegistry, verify_adr_signatures_against_policy,
};
use crate::md_sync::{
    MarkdownFrontmatter, adr_frontmatter_signing_digest, parse_markdown_adr,
};
use crate::path_globs::extract_path_globs_from_text;
use crate::policy_ratchet::{PolicyLockfile, effective_quorum_floor};
use crate::schema::{EpistemicStatus, NodeType, Reversibility};

/// Verification context for local workspace ADRs residing inside `docs/adr/`.
pub struct LocalAdrLintContext<'a> {
    pub maintainers: Option<&'a MaintainersRegistry>,
    pub policy_lock: Option<&'a PolicyLockfile>,
    pub now_iso: &'a str,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn raw_body_after_frontmatter(raw_md: &str) -> &str {
    let normalized = raw_md.strip_prefix('\u{feff}').unwrap_or(raw_md);
    let mut lines = normalized.split_inclusive('\n');
    let Some(first) = lines.next() else {
        return normalized;
    };
    if first.trim() != "---" {
        return normalized;
    }
    let mut offset = first.len();
    for line in lines {
        offset += line.len();
        let t = line.trim();
        if t == "---" || t == "..." {
            return &normalized[offset..];
        }
    }
    normalized
}

fn verify_body_blake3_variants(raw_md: &str, parsed_body: &str, expected_lower: &str) -> bool {
    let raw_body = raw_body_after_frontmatter(raw_md);
    let variants = [
        raw_body.trim_start_matches(['\r', '\n']),
        raw_body.trim_matches(['\r', '\n']),
        parsed_body.trim(),
    ];
    variants.iter().any(|candidate| {
        let actual = blake3::hash(candidate.as_bytes()).to_hex().to_string();
        constant_time_eq(actual.as_bytes(), expected_lower.as_bytes())
    })
}

fn verify_local_human_verified_adr(
    raw: &str,
    parsed_body: &str,
    raw_frontmatter_yaml: Option<&str>,
    fm: &MarkdownFrontmatter,
    uid: &str,
    ctx: &LocalAdrLintContext<'_>,
) -> Result<(), String> {
    let sb = fm.stamped_blake3.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let cs = fm.cortex_stamp.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (sb, cs)
        && !constant_time_eq(a.to_ascii_lowercase().as_bytes(), b.to_ascii_lowercase().as_bytes())
    {
        return Err("conflicting `stamped_blake3` and `cortex_stamp` digests".to_string());
    }
    let Some(stamp_raw) = sb.or(cs) else {
        return Err("`HUMAN_VERIFIED` ADR is missing `stamped_blake3` / `cortex_stamp`".to_string());
    };
    if !is_hex64(stamp_raw) {
        return Err("`stamped_blake3` is not a valid 64-hex BLAKE3 digest".to_string());
    }
    let stamp_lower = stamp_raw.to_ascii_lowercase();
    if !verify_body_blake3_variants(raw, parsed_body, &stamp_lower) {
        return Err("`stamped_blake3` does not match ADR body content".to_string());
    }

    let bound_digest = adr_frontmatter_signing_digest(fm, &stamp_lower);
    let claimed_bound_opt = fm
        .cortex_bound_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(claimed_bound) = claimed_bound_opt {
        if !is_hex64(claimed_bound) {
            return Err("`cortex_bound_blake3` is not a valid 64-hex BLAKE3 digest".to_string());
        }
        let claimed_lower = claimed_bound.to_ascii_lowercase();
        if !constant_time_eq(claimed_lower.as_bytes(), bound_digest.as_bytes()) {
            return Err("`cortex_bound_blake3` does not match bound frontmatter metadata".to_string());
        }
    } else if ctx.maintainers.is_none() && has_any_epistemic_frontmatter_field(fm) {
        return Err(
            "`HUMAN_VERIFIED` ADR declaring epistemic frontmatter fields requires verified `cortex_bound_blake3`"
                .to_string(),
        );
    }

    let is_constitutional = fm.node_type == Some(NodeType::Axiom)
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
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || !fm.cortex_sigs.is_empty();

    if let Some(reg) = ctx.maintainers {
        if reg.active_count(ctx.now_iso) == 0 {
            return Err(
                "`_genesis/maintainers.toml` has no active maintainers at current timestamp"
                    .to_string(),
            );
        }
        if !has_any_sig {
            return Err(
                "`HUMAN_VERIFIED` ADR is unsigned while `_genesis/maintainers.toml` is active"
                    .to_string(),
            );
        }
        let mut path_globs = fm.path_globs.clone();
        if path_globs.is_empty()
            && let Some(raw_fm) = raw_frontmatter_yaml
        {
            path_globs = extract_path_globs_from_text(raw_fm);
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
            &bound_digest,
            fm.cortex_sig.as_deref(),
            fm.cortex_signer.as_deref(),
            &fm.cortex_sigs,
            &target,
            lock_quorum_floor,
            ctx.now_iso,
        );
        if !audit.verdict.is_approved() {
            return Err(format!(
                "maintainer signature policy rejected sealed ADR: {:?}",
                audit.verdict
            ));
        }
    } else if lock_quorum_floor > 1 {
        return Err(format!(
            "`policy.lock.json` requires quorum >= {lock_quorum_floor} without `_genesis/maintainers.toml`"
        ));
    } else if has_any_sig {
        return Err(
            "ADR carries `cortex_sig`/`cortex_sigs` without `_genesis/maintainers.toml` to verify them"
                .to_string(),
        );
    }

    Ok(())
}

fn collect_pre_parse_lint_findings(
    raw: &str,
    source_hint: &str,
    findings: &mut Vec<AdrLintFinding>,
) {
    let byte_len = raw.len();
    if byte_len > MAX_ADR_FILE_BYTES {
        findings.push(AdrLintFinding {
            code: "ADR_SIZE_LIMIT_EXCEEDED".to_string(),
            severity: AdrLintSeverity::Error,
            message: format!(
                "{source_hint}: ADR file ({byte_len} B) exceeds {MAX_ADR_FILE_BYTES} B limit"
            ),
            line: None,
        });
    }

    let mut line_no = 1usize;
    for (byte_idx, ch) in raw.char_indices() {
        if is_forbidden_bidi_or_zw_char(byte_idx, ch) {
            findings.push(AdrLintFinding {
                code: "FORBIDDEN_UNICODE_CONTROL".to_string(),
                severity: AdrLintSeverity::Error,
                message: format!(
                    "{source_hint}:{line_no}: forbidden bidi/zero-width Unicode U+{:04X}",
                    ch as u32
                ),
                line: Some(line_no),
            });
        }
        if ch == '\n' {
            line_no += 1;
        }
    }

    for (idx, line) in raw.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        for pat in PROMPT_INJECTION_PATTERNS {
            if lower.contains(pat) {
                findings.push(AdrLintFinding {
                    code: "PROMPT_INJECTION_DETECTED".to_string(),
                    severity: AdrLintSeverity::Error,
                    message: format!(
                        "{source_hint}:{}: prompt-injection pattern `{pat}` detected",
                        idx + 1
                    ),
                    line: Some(idx + 1),
                });
            }
        }
    }
}

/// Lint a local workspace ADR inside a verified `docs/adr/` directory and return the parsed
/// document alongside the lint report so callers avoid re-parsing YAML frontmatter.
pub(crate) fn lint_local_adr_markdown_with_parsed(
    raw: &str,
    source_hint: &str,
    ctx: &LocalAdrLintContext<'_>,
) -> (AdrLintReport, Result<crate::md_sync::ParsedAdrDocument, String>) {
    let mut findings = Vec::new();
    let byte_len = raw.len();
    collect_pre_parse_lint_findings(raw, source_hint, &mut findings);

    let mut uid_out = None;
    let mut claimed_status = None;
    let mut unapproved_status_flagged = false;

    let parsed_res = parse_markdown_adr(raw);
    match &parsed_res {
        Ok(parsed) => {
            let fm = &parsed.frontmatter;
            claimed_status = fm.epistemic_status;
            let valid_uid = match fm.uid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) if is_valid_adr_uid(u) => {
                    uid_out = Some(u.to_string());
                    Some(u.to_string())
                }
                Some(bad) => {
                    uid_out = Some(bad.to_string());
                    findings.push(AdrLintFinding {
                        code: "INVALID_ADR_UID".to_string(),
                        severity: AdrLintSeverity::Error,
                        message: format!(
                            "{source_hint}: invalid `uid` `{bad}` (expected `^[A-Z][A-Z0-9_-]{{1,63}}$`)"
                        ),
                        line: Some(1),
                    });
                    None
                }
                None => {
                    findings.push(AdrLintFinding {
                        code: "INVALID_ADR_UID".to_string(),
                        severity: AdrLintSeverity::Error,
                        message: format!("{source_hint}: missing required frontmatter `uid`"),
                        line: Some(1),
                    });
                    None
                }
            };

            match claimed_status {
                Some(EpistemicStatus::Constitutional) => {
                    unapproved_status_flagged = true;
                    findings.push(AdrLintFinding {
                        code: "UNAPPROVED_EPISTEMIC_STATUS".to_string(),
                        severity: AdrLintSeverity::Error,
                        message: format!(
                            "{source_hint}: Markdown ADR cannot declare `CONSTITUTIONAL` status"
                        ),
                        line: Some(1),
                    });
                }
                Some(EpistemicStatus::HumanVerified) => {
                    let verify_res = match valid_uid.as_deref() {
                        Some(uid) => verify_local_human_verified_adr(
                            raw,
                            &parsed.body,
                            parsed.raw_frontmatter_yaml.as_deref(),
                            fm,
                            uid,
                            ctx,
                        ),
                        None => Err("cannot verify sealed ADR without a valid `uid`".to_string()),
                    };
                    if let Err(reason) = verify_res {
                        unapproved_status_flagged = true;
                        findings.push(AdrLintFinding {
                            code: "UNAPPROVED_EPISTEMIC_STATUS".to_string(),
                            severity: AdrLintSeverity::Error,
                            message: format!("{source_hint}: {reason}"),
                            line: Some(1),
                        });
                    }
                }
                Some(EpistemicStatus::Provisional) | None => {}
            }

            validate_epistemic_frontmatter_invariants(
                fm,
                valid_uid.as_deref(),
                source_hint,
                &mut findings,
            );
            collect_adr_hygiene_warnings(
                raw,
                source_hint,
                fm,
                valid_uid.as_deref(),
                &mut findings,
            );
        }
        Err(err) => findings.push(AdrLintFinding {
            code: "INVALID_FRONTMATTER".to_string(),
            severity: AdrLintSeverity::Error,
            message: format!("{source_hint}: {err}"),
            line: Some(1),
        }),
    }

    let ok = findings.iter().all(|f| f.severity != AdrLintSeverity::Error);
    let report = AdrLintReport {
        source_hint: source_hint.to_string(),
        ok,
        uid: uid_out,
        claimed_epistemic_status: claimed_status,
        unapproved_status_flagged,
        byte_len,
        findings,
    };
    (report, parsed_res)
}

/// Lint a local workspace ADR inside a verified `docs/adr/` directory.
///
/// Enforces all size, Trojan-Source bidi/zero-width, prompt-injection, frontmatter, UID, and
/// hygiene checks from [`crate::adr_registry::lint_adr_markdown`], while allowing `HUMAN_VERIFIED`
/// ADRs only when their cryptographic body/frontmatter stamp (and maintainer quorum when
/// `_genesis/maintainers.toml` is active) verifies cleanly. `CONSTITUTIONAL` Markdown ADRs are
/// always rejected.
pub fn lint_local_adr_markdown(
    raw: &str,
    source_hint: &str,
    ctx: &LocalAdrLintContext<'_>,
) -> AdrLintReport {
    lint_local_adr_markdown_with_parsed(raw, source_hint, ctx).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintainers::{
        ApprovalPolicy, MaintainerEntry, MaintainersRegistry, format_test_ring_pubkey,
        sign_adr_test_ring, sign_adr_veto_test_ring,
    };
    use crate::md_sync::compute_adr_body_blake3;
    use crate::policy_ratchet::{PolicyControls, PolicyLockfile};
    use std::collections::{BTreeMap, BTreeSet};

    fn solo_ctx() -> LocalAdrLintContext<'static> {
        LocalAdrLintContext {
            maintainers: None,
            policy_lock: None,
            now_iso: "2026-12-22T00:00:00Z",
        }
    }

    #[test]
    fn lint_local_adr_verifies_solo_stamps_custom_uids_rejects_tamper_and_enforces_team_policy() {
        let body = "# RFC-042: Custom Queue Policy\n\n## Context\nNeed deterministic queue bounds.\n\n## Decision\nCap queue depth at 1024 items.\n\n## Alternatives Considered\nUnbounded channels.\n\n## Consequences\nExplicit backpressure.\n\n## Steelman Coverage\nEvaluated burst latency.\n";
        let stamp = blake3::hash(body.as_bytes()).to_hex().to_string();
        let fm = MarkdownFrontmatter {
            uid: Some("RFC-042".into()),
            title: Some("Custom Queue Policy".into()),
            node_type: Some(NodeType::Decision),
            reversibility: Some(Reversibility::OneWayDoor),
            epistemic_status: Some(EpistemicStatus::HumanVerified),
            sensitivity: Some(crate::schema::Sensitivity::Public),
            path_globs: vec!["src/queue/**".into()],
            ..Default::default()
        };
        let bound = adr_frontmatter_signing_digest(&fm, &stamp);

        // 1. Valid solo sealed ADR with non-ADR custom UID + cortex_bound_blake3 passes.
        let sealed_with_bound = format!(
            "---\nuid: RFC-042\ntitle: Custom Queue Policy\nnode_type: DECISION\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: public\npath_globs: [\"src/queue/**\"]\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\n---\n\n{body}"
        );
        let rep = lint_local_adr_markdown(&sealed_with_bound, "docs/adr/RFC-042.md", &solo_ctx());
        assert!(rep.ok, "valid solo sealed ADR must pass: {:?}", rep.findings);
        assert_eq!(compute_adr_body_blake3(&sealed_with_bound), stamp);

        // 2. Legacy solo sealed ADR without cortex_bound_blake3 also passes.
        let sealed_legacy = format!(
            "---\nuid: RFC-042\ntitle: Custom Queue Policy\nnode_type: DECISION\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: public\nstamped_blake3: {stamp}\n---\n\n{body}"
        );
        assert!(lint_local_adr_markdown(&sealed_legacy, "docs/adr/RFC-042.md", &solo_ctx()).ok);

        // 3. Body tamper, frontmatter tamper, unstamped, and CONSTITUTIONAL fail closed.
        let tampered_body = format!("{sealed_with_bound}\nTampered line.\n");
        let rep_tb = lint_local_adr_markdown(&tampered_body, "docs/adr/RFC-042.md", &solo_ctx());
        assert!(!rep_tb.ok && rep_tb.unapproved_status_flagged);

        let tampered_fm = sealed_with_bound.replace("src/queue/**", "src/other/**");
        let rep_tf = lint_local_adr_markdown(&tampered_fm, "docs/adr/RFC-042.md", &solo_ctx());
        assert!(!rep_tf.ok && rep_tf.unapproved_status_flagged);

        let constitutional_md = sealed_with_bound.replace("HUMAN_VERIFIED", "CONSTITUTIONAL");
        let rep_c = lint_local_adr_markdown(&constitutional_md, "docs/adr/RFC-042.md", &solo_ctx());
        assert!(!rep_c.ok && rep_c.unapproved_status_flagged);

        // 4. Solo mode with quorum > 1 fails closed.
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
        let q2_ctx = LocalAdrLintContext {
            maintainers: None,
            policy_lock: Some(&lock),
            now_iso: "2026-12-22T00:00:00Z",
        };
        assert!(!lint_local_adr_markdown(&sealed_with_bound, "docs/adr/RFC-042.md", &q2_ctx).ok);

        // 5. Team mode: unsigned fails closed; valid signature passes; veto fails closed.
        let alice_key = [0x42u8; 32];
        let alice_pub = format_test_ring_pubkey(&alice_key);
        let reg = MaintainersRegistry {
            quorum_two_way_door: Some(1),
            quorum_one_way_door: Some(1),
            maintainers: vec![MaintainerEntry {
                id: "alice".into(),
                name: "Alice".into(),
                role: "architect".into(),
                pubkey: alice_pub,
                scopes: vec!["**".into()],
                revoked_after: None,
            }],
            approval_policies: vec![ApprovalPolicy {
                name: "queue-guard".into(),
                path_globs: vec!["src/queue/**".into()],
                veto_roles: vec!["architect".into()],
                ..Default::default()
            }],
        };
        let team_ctx = LocalAdrLintContext {
            maintainers: Some(&reg),
            policy_lock: None,
            now_iso: "2026-12-22T00:00:00Z",
        };
        assert!(!lint_local_adr_markdown(&sealed_with_bound, "docs/adr/RFC-042.md", &team_ctx).ok);

        let sig = sign_adr_test_ring("alice", &alice_key, "RFC-042", &bound);
        let team_signed = format!(
            "---\nuid: RFC-042\ntitle: Custom Queue Policy\nnode_type: DECISION\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: public\npath_globs: [\"src/queue/**\"]\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\ncortex_sigs:\n  - signer: alice\n    decision: approve\n    sig: \"{sig}\"\n---\n\n{body}"
        );
        let rep_ts = lint_local_adr_markdown(&team_signed, "docs/adr/RFC-042.md", &team_ctx);
        assert!(rep_ts.ok, "valid team-signed ADR must pass: {:?}", rep_ts.findings);

        let veto_sig = sign_adr_veto_test_ring("alice", &alice_key, "RFC-042", &bound);
        let team_vetoed = format!(
            "---\nuid: RFC-042\ntitle: Custom Queue Policy\nnode_type: DECISION\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: public\npath_globs: [\"src/queue/**\"]\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\ncortex_sigs:\n  - signer: alice\n    decision: approve\n    sig: \"{sig}\"\n  - signer: alice\n    decision: veto\n    sig: \"{veto_sig}\"\n---\n\n{body}"
        );
        let rep_tv = lint_local_adr_markdown(&team_vetoed, "docs/adr/RFC-042.md", &team_ctx);
        assert!(!rep_tv.ok && rep_tv.unapproved_status_flagged);

        // 6. Conflicting stamped_blake3 vs cortex_stamp and solo stray sig fail closed.
        let conflict_stamp = format!(
            "---\nuid: RFC-042\ntitle: Custom Queue Policy\nnode_type: DECISION\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: public\nstamped_blake3: {stamp}\ncortex_stamp: {}\n---\n\n{body}",
            "a".repeat(64)
        );
        assert!(!lint_local_adr_markdown(&conflict_stamp, "docs/adr/RFC-042.md", &solo_ctx()).ok);
        assert!(!lint_local_adr_markdown(&team_signed, "docs/adr/RFC-042.md", &solo_ctx()).ok);

        // 7. NodeType::Axiom activates `risk_tags = ["constitutional"]` RBAC policy and high-risk quorum.
        let ax_fm = MarkdownFrontmatter {
            uid: Some("AX-LOCAL-01".into()),
            title: Some("Local Axiom".into()),
            node_type: Some(NodeType::Axiom),
            reversibility: Some(Reversibility::TwoWayDoor),
            epistemic_status: Some(EpistemicStatus::HumanVerified),
            sensitivity: Some(crate::schema::Sensitivity::Public),
            ..Default::default()
        };
        let ax_bound = adr_frontmatter_signing_digest(&ax_fm, &stamp);
        let ax_sig = sign_adr_test_ring("alice", &alice_key, "AX-LOCAL-01", &ax_bound);
        let ax_md = format!(
            "---\nuid: AX-LOCAL-01\ntitle: Local Axiom\nnode_type: AXIOM\nepistemic_status: HUMAN_VERIFIED\nreversibility: two_way_door\nsensitivity: public\nstamped_blake3: {stamp}\ncortex_bound_blake3: {ax_bound}\ncortex_sigs:\n  - signer: alice\n    decision: approve\n    sig: \"{ax_sig}\"\n---\n\n{body}"
        );
        let mut const_reg = reg.clone();
        const_reg.approval_policies = vec![ApprovalPolicy {
            name: "constitutional-guard".into(),
            risk_tags: vec!["constitutional".into()],
            min_quorum: Some(1),
            required_roles: vec!["security".into()],
            ..Default::default()
        }];
        let const_ctx = LocalAdrLintContext {
            maintainers: Some(&const_reg),
            policy_lock: None,
            now_iso: "2026-12-22T00:00:00Z",
        };
        let rep_ax = lint_local_adr_markdown(&ax_md, "docs/adr/AX-LOCAL-01.md", &const_ctx);
        assert!(
            !rep_ax.ok && rep_ax.unapproved_status_flagged,
            "NodeType::Axiom must trigger constitutional risk_tags policy requiring security role"
        );

        // 8. Team registry with 0 active maintainers fails closed.
        let mut revoked_reg = reg;
        revoked_reg.maintainers[0].revoked_after = Some("2026-01-01T00:00:00Z".into());
        let revoked_ctx = LocalAdrLintContext {
            maintainers: Some(&revoked_reg),
            policy_lock: None,
            now_iso: "2026-12-22T00:00:00Z",
        };
        assert!(!lint_local_adr_markdown(&team_signed, "docs/adr/RFC-042.md", &revoked_ctx).ok);
    }
}
