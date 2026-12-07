//! Phase 2 Integration Test Suite for `ADR-0004` (Domain-Scoped Maintainer RBAC, Veto Policies,
//! Multi-Signature Git ADRs, Uniform Quorum-1/TTY Closure) + `DF-05`/`DF-08`/`DF-09` core primitives.

#![forbid(unsafe_code)]

use cortex_core::db;
use cortex_core::relay_sync::{
    compute_relay_payload_blake3, sign_relay_event_ssh_keygen, sign_relay_event_veto_ssh_keygen,
    apply_relay_event_to_engine_at,
};
use cortex_core::rule_packs::{PackAdrEntry, RULE_PACK_SCHEMA_VERSION, RulePackManifest, verify_rule_pack};
use cortex_core::{
    ADR_WARN_MISSING_SECTION, ADR_WARN_MULTI_PHASE_BLOAT, ADR_WARN_STALE_STATUS_PROSE,
    AdrLintSeverity, AdrSignatureEntry, AdrSignedMetadata, Constitution, CortexEngine,
    DecisionScopeTarget, DeterministicEmbedder, EdgeRelation, Embedder, EpistemicStatus,
    GovernanceVerdict,
    HitlAction, MAX_ADR_SIGNATURES, MAX_APPROVAL_POLICIES, MAX_POLICY_LIST_ITEMS,
    MaintainersRegistry, MarkdownFrontmatter, NodeType, POLICY_LOCK_SCHEMA_VERSION, PolicyControls,
    PolicyTemplateKind, RcuIndex, RelayApplyOutcome, RelayEventKind, RelayEventPayload,
    RelaySyncEvent, Reversibility, Sensitivity, SignatureDecision, SqlitePool,
    adr_frontmatter_bound_digest, adr_frontmatter_signing_digest, compute_policy_lock,
    evaluate_relay_event_verdict, globs_overlap, lint_adr_markdown, maintainer_scope_covers_target,
    normalize_external_adr_to_provisional, parse_markdown_adr, sign_adr_ssh_keygen,
    sign_adr_veto_sshsig, sign_hitl_reject_sshsig, sync_markdown_dir_readonly,
    sync_markdown_file_readonly, verify_adr_signature, verify_adr_signatures_against_policy,
    verify_adr_veto_sshsig, verify_hitl_reject_sshsig, verify_policy_lock_nofollow,
    write_policy_lock_nofollow,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx_adr0004_p2_{label}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gen_ephemeral_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
    let priv_path = dir.join(name);
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
        .arg(&priv_path)
        .status()
        .expect("spawn ssh-keygen");
    assert!(st.success(), "ssh-keygen failed for {name}");
    let pub_raw = fs::read_to_string(priv_path.with_extension("pub")).expect("read .pub");
    (priv_path, pub_raw.trim().to_string())
}

fn indent_yaml_block(pem: &str, spaces: usize) -> String {
    let pad = " ".repeat(spaces);
    pem.lines()
        .map(|l| format!("{pad}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

// ============================================================================
// 1. TOML Parser Strict Allowlist, RBAC Scopes, Approval Policies & Legacy Compat
// ============================================================================

#[test]
fn p2_maintainers_toml_strict_allowlist_rbac_scopes_policies_and_legacy_compat() {
    let tmp = TempDirGuard::new("toml_parser");
    let (_, pub_alice) = gen_ephemeral_ed25519(tmp.path(), "alice");
    let (_, pub_bob) = gen_ephemeral_ed25519(tmp.path(), "bob");

    // Legacy `maintainers.toml` (without `scopes` or `[[approval_policies]]`) remains 100% compatible.
    let legacy = format!(
        "# Legacy registry\n\
         version = \"1\"\n\
         quorum_two_way_door = 1\n\
         quorum_one_way_door = 2\n\n\
         [[maintainers]]\n\
         id = \"alice\"\n\
         name = \"Alice\"\n\
         role = \"lead\"\n\
         pubkey = \"{pub_alice}\"\n"
    );
    let reg_legacy = MaintainersRegistry::from_toml_str(&legacy).expect("legacy toml parses");
    assert_eq!(reg_legacy.maintainers.len(), 1);
    assert!(reg_legacy.maintainers[0].scopes.is_empty());
    assert!(reg_legacy.maintainers[0].is_global_scope());
    assert!(reg_legacy.approval_policies.is_empty());

    // Extended RBAC TOML with multi-line arrays, comments, and trailing commas.
    let extended = format!(
        "version = \"1\"\n\
         quorum_two_way_door = 1\n\
         quorum_one_way_door = 2\n\n\
         [[maintainers]]\n\
         id = \"alice-sec\"\n\
         name = \"Alice Sec\"\n\
         role = \"security\"\n\
         pubkey = \"{pub_alice}\"\n\
         scopes = [\n\
           \"crates/auth/**\", # auth module\n\
           \"infra/**\",\n\
         ]\n\n\
         [[maintainers]]\n\
         id = \"bob-ui\"\n\
         name = \"Bob UI\"\n\
         role = \"frontend\"\n\
         pubkey = \"{pub_bob}\"\n\
         scopes = [\"crates/ui/**\"] # inline comment\n\n\
         [[approval_policies]]\n\
         name = \"auth-and-security-boundary\"\n\
         path_globs = [\n\
           \"crates/auth/**\",\n\
           \"infra/**\",\n\
         ]\n\
         risk_tags = [\"security\", \"one_way_door\"]\n\
         min_quorum = 2\n\
         required_roles = [\"security\"]\n\
         veto_roles = [\"security\", \"architect\"]\n"
    );
    let reg = MaintainersRegistry::from_toml_str(&extended).expect("extended RBAC toml parses");
    assert_eq!(reg.maintainers.len(), 2);
    assert_eq!(reg.maintainers[0].scopes, vec!["crates/auth/**", "infra/**"]);
    assert!(!reg.maintainers[0].is_global_scope());
    assert_eq!(reg.approval_policies.len(), 1);
    assert_eq!(reg.approval_policies[0].name, "auth-and-security-boundary");
    assert_eq!(reg.approval_policies[0].min_quorum, Some(2));

    let base_m = format!("[[maintainers]]\nid = \"alice\"\npubkey = \"{pub_alice}\"\n");

    // Deprecated/unknown `quorum = 2` fails closed with actionable remediation hint.
    let err_quorum = MaintainersRegistry::from_toml_str(&format!("quorum = 2\n{base_m}"))
        .expect_err("must reject `quorum = 2`");
    assert!(
        err_quorum.contains("quorum_two_way_door") && err_quorum.contains("quorum_one_way_door"),
        "expected remediation hint, got: {err_quorum}"
    );

    let too_many_list = (0..=MAX_POLICY_LIST_ITEMS)
        .map(|i| format!("\"crates/m{i}/**\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut too_many_policies = base_m.clone();
    for i in 0..=MAX_APPROVAL_POLICIES {
        too_many_policies.push_str(&format!("[[approval_policies]]\nname = \"p-{i}\"\n"));
    }

    for (label, invalid) in [
        ("typo top-level key", format!("quorun_one_way_door = 2\n{base_m}")),
        ("zero top-level quorum", format!("quorum_one_way_door = 0\n{base_m}")),
        ("unknown table header", format!("{base_m}[[policies]]\nname = \"x\"\n")),
        ("single-bracket table", format!("{base_m}[extra]\nk = \"v\"\n")),
        ("unknown maintainer key", format!("{base_m}team = \"sec\"\n")),
        ("explicit empty scopes", format!("{base_m}scopes = []\n")),
        ("blank scope element", format!("{base_m}scopes = [\"  \"]\n")),
        ("parent traversal scope", format!("{base_m}scopes = [\"crates/../etc/**\"]\n")),
        ("nul byte in scope", format!("{base_m}scopes = [\"crates/a\0b/**\"]\n")),
        (">64 scope items", format!("{base_m}scopes = [{too_many_list}]\n")),
        (
            "unknown policy key",
            format!("{base_m}[[approval_policies]]\nname = \"p1\"\nunknown = \"x\"\n"),
        ),
        (
            "min_quorum = 0",
            format!("{base_m}[[approval_policies]]\nname = \"p1\"\nmin_quorum = 0\n"),
        ),
        (
            "duplicate policy names",
            format!("{base_m}[[approval_policies]]\nname = \"dup\"\n[[approval_policies]]\nname = \"dup\"\n"),
        ),
        (
            "traversal in policy path_globs",
            format!("{base_m}[[approval_policies]]\nname = \"p1\"\npath_globs = [\"../secrets/**\"]\n"),
        ),
        (
            "nul in policy risk_tags",
            format!("{base_m}[[approval_policies]]\nname = \"p1\"\nrisk_tags = [\"sec\0\"]\n"),
        ),
        (">64 approval_policies", too_many_policies),
    ] {
        assert!(
            MaintainersRegistry::from_toml_str(&invalid).is_err(),
            "from_toml_str MUST fail closed on `{label}`"
        );
    }
}

// ============================================================================
// 2. Policy Evaluation: Anti-Bypass Globs, Asymmetric Scopes, Monotonic Ratchet, Veto & Dedup
// ============================================================================

#[test]
fn p2_policy_evaluator_anti_bypass_globs_scopes_monotonic_ratchet_revocation_and_unsatisfiable() {
    let tmp = TempDirGuard::new("policy_eval");
    let (_, pub_sec) = gen_ephemeral_ed25519(tmp.path(), "sec");
    let (_, pub_arch) = gen_ephemeral_ed25519(tmp.path(), "arch");
    let (_, pub_ui) = gen_ephemeral_ed25519(tmp.path(), "ui");
    let (_, pub_dba) = gen_ephemeral_ed25519(tmp.path(), "dba");
    let (_, pub_rev) = gen_ephemeral_ed25519(tmp.path(), "rev");

    // Symmetric `globs_overlap` defeats widening to `**` or `crates/**`.
    for (a, b, expected) in [
        ("crates/auth/**", "**", true),
        ("crates/auth/**", "crates/**", true),
        ("crates/auth/**", "crates/auth/jwt.rs", true),
        ("crates/auth/*.rs", "crates/*/jwt.rs", true),
        ("crates/auth/*.rs", "crates/auth/*.ts", false),
        ("crates/auth/**", "crates/ui/**", false),
    ] {
        assert_eq!(globs_overlap(a, b), expected, "globs_overlap({a}, {b})");
        assert_eq!(globs_overlap(b, a), expected, "symmetry globs_overlap({b}, {a})");
    }

    // Asymmetric `maintainer_scope_covers_target` prevents scoped maintainer from approving broader target.
    let ui_scopes = vec!["crates/ui/**".to_string()];
    assert!(maintainer_scope_covers_target(&ui_scopes, &["crates/ui/button.tsx".into()]));
    assert!(maintainer_scope_covers_target(&ui_scopes, &["crates/ui/forms/**".into()]));
    assert!(!maintainer_scope_covers_target(&ui_scopes, &["crates/**".into()]));
    assert!(!maintainer_scope_covers_target(&ui_scopes, &["**".into()]));
    assert!(!maintainer_scope_covers_target(&ui_scopes, &[]));
    assert!(maintainer_scope_covers_target(&[], &[]));

    let toml = format!(
        "version = \"1\"\n\
         quorum_two_way_door = 1\n\
         quorum_one_way_door = 2\n\n\
         [[maintainers]]\n\
         id = \"alice-sec\"\n\
         role = \"security\"\n\
         pubkey = \"{pub_sec}\"\n\
         scopes = [\"crates/auth/**\", \"migrations/**\"]\n\n\
         [[maintainers]]\n\
         id = \"bob-arch\"\n\
         role = \"architect\"\n\
         pubkey = \"{pub_arch}\"\n\n\
         [[maintainers]]\n\
         id = \"carol-ui\"\n\
         role = \"frontend\"\n\
         pubkey = \"{pub_ui}\"\n\
         scopes = [\"crates/ui/**\"]\n\n\
         [[maintainers]]\n\
         id = \"dan-dba\"\n\
         role = \"dba\"\n\
         pubkey = \"{pub_dba}\"\n\
         scopes = [\"migrations/**\"]\n\n\
         [[maintainers]]\n\
         id = \"eve-revoked\"\n\
         role = \"security\"\n\
         pubkey = \"{pub_rev}\"\n\
         revoked_after = \"2025-12-31\"\n\n\
         [[approval_policies]]\n\
         name = \"auth-gate\"\n\
         path_globs = [\"crates/auth/**\"]\n\
         risk_tags = [\"security\", \"one_way_door\"]\n\
         min_quorum = 2\n\
         required_roles = [\"security\"]\n\
         veto_roles = [\"security\"]\n\n\
         [[approval_policies]]\n\
         name = \"migration-gate\"\n\
         path_globs = [\"migrations/**\"]\n\
         min_quorum = 2\n\
         required_roles = [\"dba\"]\n\
         veto_roles = [\"architect\"]\n"
    );
    let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse registry");
    let now = "2026-11-26T12:00:00Z";

    // A. Unscoped ADR (empty `path_globs`) matches ALL path-scoped policies AND requires global maintainers.
    let unscoped_target = DecisionScopeTarget {
        path_globs: &[],
        risk_tags: &[],
        is_high_risk: true,
        is_constitutional: false,
    };
    let eff_unscoped = reg.evaluate_effective_policy(&unscoped_target, 1, now);
    assert_eq!(eff_unscoped.matched_policy_names, vec!["auth-gate", "migration-gate"]);
    assert!(eff_unscoped.required_roles.contains("security"));
    assert!(eff_unscoped.required_roles.contains("dba"));
    assert!(eff_unscoped.veto_roles.contains("security"));
    assert!(eff_unscoped.veto_roles.contains("architect"));
    // Only `bob-arch` is global & active (`eve-revoked` is revoked at `now`) -> unsatisfiable!
    assert_eq!(eff_unscoped.eligible_maintainer_ids.len(), 1);
    assert!(eff_unscoped.eligible_maintainer_ids.contains("bob-arch"));
    assert!(eff_unscoped.unsatisfiable_reason.is_some());

    // B. Widening ADR `path_globs` to `["**"]` STILL matches `auth-gate` & `migration-gate` (anti-bypass!).
    let wide_paths = vec!["**".to_string()];
    let wide_target = DecisionScopeTarget {
        path_globs: &wide_paths,
        risk_tags: &[],
        is_high_risk: true,
        is_constitutional: false,
    };
    let eff_wide = reg.evaluate_effective_policy(&wide_target, 1, now);
    assert_eq!(eff_wide.matched_policy_names, vec!["auth-gate", "migration-gate"]);
    assert!(!eff_wide.eligible_maintainer_ids.contains("carol-ui"));
    assert!(!eff_wide.eligible_maintainer_ids.contains("alice-sec"));

    // C. Narrow `crates/auth/jwt.rs` target: matches `auth-gate` only.
    let auth_paths = vec!["crates/auth/jwt.rs".to_string()];
    let auth_target = DecisionScopeTarget {
        path_globs: &auth_paths,
        risk_tags: &["security".to_string()],
        is_high_risk: true,
        is_constitutional: false,
    };
    // Duplicate signer `alice-sec` + revoked `eve-revoked` + out-of-scope `carol-ui` -> Denied!
    let v_bad = reg.evaluate_decision_signatures(
        &auth_target,
        1,
        now,
        &[
            "alice-sec".into(),
            "alice-sec".into(),
            "eve-revoked".into(),
            "carol-ui".into(),
        ],
        &[],
    );
    assert!(!v_bad.is_approved());

    // Monotonic ratchet: `policy_lock_quorum_floor = 3` overrides `min_quorum = 2` -> Unsatisfiable!
    let v_ratchet = reg.evaluate_decision_signatures(
        &auth_target,
        3,
        now,
        &["alice-sec".into(), "bob-arch".into()],
        &[],
    );
    assert!(!v_ratchet.is_approved());
    assert_eq!(v_ratchet.effective_policy().effective_min_quorum, 3);
    assert!(v_ratchet.reason().unwrap_or("").contains("UNSATISFIABLE_QUORUM"));

    // `alice-sec` + `bob-arch` satisfy quorum=2 + required_roles=["security"] at floor=2.
    let v_ok = reg.evaluate_decision_signatures(
        &auth_target,
        2,
        now,
        &["alice-sec".into(), "bob-arch".into()],
        &[],
    );
    assert!(v_ok.is_approved());

    // `alice-sec` vetoing (role `security` in `auth-gate.veto_roles`) overrides all approvals!
    let v_veto = reg.evaluate_decision_signatures(
        &auth_target,
        1,
        now,
        &["alice-sec".into(), "bob-arch".into()],
        &["alice-sec".into()],
    );
    assert!(v_veto.is_vetoed());

    // Non-veto role (`carol-ui`) cannot veto `auth-gate`!
    let v_ignored_veto = reg.evaluate_decision_signatures(
        &auth_target,
        1,
        now,
        &["alice-sec".into(), "bob-arch".into()],
        &["carol-ui".into()],
    );
    assert!(v_ignored_veto.is_approved());
}

// ============================================================================
// 3. Real `ssh-keygen` Multi-Sig Verification, Domain-Separated Veto & `risk_tags` Digest
// ============================================================================

#[test]
fn p2_real_ed25519_multisig_veto_domain_separation_and_conditional_risk_tags_digest() {
    let tmp = TempDirGuard::new("ed25519_multisig");
    let (priv_sec, pub_sec) = gen_ephemeral_ed25519(tmp.path(), "alice_sec");
    let (priv_arch, pub_arch) = gen_ephemeral_ed25519(tmp.path(), "bob_arch");
    let (priv_ui, pub_ui) = gen_ephemeral_ed25519(tmp.path(), "carol_ui");

    // 100% bit-for-bit v2 digest stability when `risk_tags` is empty or blank (ADR-0001..0003).
    let stamp = blake3::hash(b"ADR body content\n").to_hex().to_string();
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-adr-frontmatter-v2\n");
    for (k, v) in [
        ("stamped_blake3", stamp.as_str()),
        ("title", "Domain RBAC"),
        ("node_type", "DECISION"),
        ("reversibility", "one_way_door"),
        ("sensitivity", "public"),
    ] {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.len().to_string().as_bytes());
        h.update(b":");
        h.update(v.as_bytes());
        h.update(b"\n");
    }
    let expected_v2 = h.finalize().to_hex().to_string();

    let empty_meta = AdrSignedMetadata {
        title: "Domain RBAC",
        node_type: "DECISION",
        reversibility: "one_way_door",
        sensitivity: "public",
        path_globs: &[],
        risk_tags: &[],
        supersedes: &[],
    };
    assert_eq!(adr_frontmatter_bound_digest(&stamp, &empty_meta), expected_v2);
    let blank_tags = vec!["  ".to_string(), "".to_string()];
    assert_eq!(
        adr_frontmatter_bound_digest(&stamp, &AdrSignedMetadata { risk_tags: &blank_tags, ..empty_meta }),
        expected_v2
    );

    let sec_tags = vec!["security".to_string()];
    let bound_tagged = adr_frontmatter_bound_digest(
        &stamp,
        &AdrSignedMetadata {
            risk_tags: &sec_tags,
            ..empty_meta
        },
    );
    assert_ne!(bound_tagged, expected_v2);

    let toml = format!(
        "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
         [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{pub_sec}\"\nscopes = [\"crates/auth/**\"]\n\
         [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{pub_arch}\"\n\
         [[maintainers]]\nid = \"carol-ui\"\nrole = \"frontend\"\npubkey = \"{pub_ui}\"\nscopes = [\"crates/ui/**\"]\n\
         [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nrisk_tags = [\"security\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\", \"architect\"]\n"
    );
    let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse reg");
    let now = "2026-11-26T12:00:00Z";
    let auth_paths = vec!["crates/auth/session.rs".to_string()];
    let target = DecisionScopeTarget {
        path_globs: &auth_paths,
        risk_tags: &sec_tags,
        is_high_risk: true,
        is_constitutional: false,
    };

    let sig_alice_approve =
        sign_adr_ssh_keygen(&priv_sec, "ADR-404", &bound_tagged).expect("alice sign approve");
    let sig_bob_approve =
        sign_adr_ssh_keygen(&priv_arch, "ADR-404", &bound_tagged).expect("bob sign approve");
    let sig_bob_veto =
        sign_adr_veto_sshsig(&priv_arch, "ADR-404", &bound_tagged).expect("bob sign veto");
    let sig_carol_approve =
        sign_adr_ssh_keygen(&priv_ui, "ADR-404", &bound_tagged).expect("carol sign approve");

    // Domain separation: approve sig CANNOT replay as veto, and veto sig CANNOT replay as approve!
    assert_eq!(
        verify_adr_veto_sshsig(&reg, "ADR-404", &bound_tagged, &sig_alice_approve, Some("alice-sec"), now),
        None
    );
    assert_eq!(
        verify_adr_signature(&reg, "ADR-404", &bound_tagged, &sig_bob_veto, Some("bob-arch"), now),
        None
    );

    // HITL reject domain separation (`cortex-hitl-reject-v1`).
    let hitl_reject_sig = sign_hitl_reject_sshsig(
        &priv_sec,
        "MUT-404",
        "ADR-404",
        &bound_tagged,
        "alice-sec",
    )
    .expect("sign hitl reject");
    assert_eq!(
        verify_hitl_reject_sshsig(&reg, "MUT-404", "ADR-404", &bound_tagged, "alice-sec", &hitl_reject_sig, now),
        Some("alice-sec".to_string())
    );
    assert_eq!(
        verify_hitl_reject_sshsig(&reg, "MUT-404", "ADR-999", &bound_tagged, "alice-sec", &hitl_reject_sig, now),
        None
    );
    assert_eq!(
        verify_hitl_reject_sshsig(&reg, "MUT-404", "ADR-404", &bound_tagged, "bob-arch", &hitl_reject_sig, now),
        None
    );

    // Legacy `cortex_sig` (alice-sec) + `cortex_sigs` (bob-arch) passes quorum=2 + security role!
    // Out-of-scope carol-ui is pre-filtered before ssh-keygen and recorded in rejected_entries.
    let audit_ok = verify_adr_signatures_against_policy(
        &reg,
        "ADR-404",
        &bound_tagged,
        Some(&sig_alice_approve),
        Some("alice-sec"),
        &[
            AdrSignatureEntry {
                signer: "carol-ui".into(),
                sig: sig_carol_approve,
                decision: SignatureDecision::Approve,
                signed_at: None,
                reason: None,
            },
            AdrSignatureEntry {
                signer: "bob-arch".into(),
                sig: sig_bob_approve.clone(),
                decision: SignatureDecision::Approve,
                signed_at: Some(now.into()),
                reason: None,
            },
        ],
        &target,
        1,
        now,
    );
    assert!(audit_ok.verdict.is_approved(), "{audit_ok:?}");
    assert_eq!(audit_ok.verified_approvers.len(), 2);
    assert!(audit_ok.rejected_entries.iter().any(|r| r.contains("carol-ui")));

    // Adding Bob's domain-separated veto unconditionally overrides the 2 valid approvals!
    let audit_vetoed = verify_adr_signatures_against_policy(
        &reg,
        "ADR-404",
        &bound_tagged,
        Some(&sig_alice_approve),
        Some("alice-sec"),
        &[
            AdrSignatureEntry {
                signer: "bob-arch".into(),
                sig: sig_bob_approve,
                decision: SignatureDecision::Approve,
                signed_at: None,
                reason: None,
            },
            AdrSignatureEntry {
                signer: "bob-arch".into(),
                sig: sig_bob_veto,
                decision: SignatureDecision::Veto,
                signed_at: Some(now.into()),
                reason: Some("Missing key rotation runbook".into()),
            },
        ],
        &target,
        1,
        now,
    );
    assert!(audit_vetoed.verdict.is_vetoed(), "{audit_vetoed:?}");
    assert!(audit_vetoed.verified_vetoers.contains("bob-arch"));

    // > MAX_ADR_SIGNATURES fails closed immediately.
    let excess: Vec<AdrSignatureEntry> = (0..=MAX_ADR_SIGNATURES)
        .map(|i| AdrSignatureEntry {
            signer: format!("ghost-{i}"),
            sig: "bogus".into(),
            decision: SignatureDecision::Approve,
            signed_at: None,
            reason: None,
        })
        .collect();
    let audit_excess = verify_adr_signatures_against_policy(
        &reg,
        "ADR-404",
        &bound_tagged,
        None,
        None,
        &excess,
        &target,
        1,
        now,
    );
    assert!(!audit_excess.verdict.is_approved());
    assert_eq!(audit_excess.truncated_excess_signatures, 1);
}

// ============================================================================
// 4. `policy_ratchet` Fail-Closed Parse Validation of `_genesis/maintainers.toml`
// ============================================================================

#[test]
fn p2_policy_ratchet_parse_validates_maintainers_toml_fail_closed() {
    let tmp = TempDirGuard::new("policy_ratchet");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir");
    let (_, pub_alice) = gen_ephemeral_ed25519(tmp.path(), "alice");
    let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);

    // Malformed `maintainers.toml` (`quorum = 2`) fails closed before sealing.
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!("quorum = 2\n[[maintainers]]\nid = \"alice\"\npubkey = \"{pub_alice}\"\n"),
    )
    .expect("write bad toml");
    let err_seal = compute_policy_lock(&ws, &controls, &[])
        .expect_err("compute_policy_lock must reject malformed maintainers.toml");
    assert!(err_seal.contains("POLICY_TAMPER_DETECTED"), "{err_seal}");

    // Valid RBAC `maintainers.toml` seals into schema_version 1.1 and verifies cleanly.
    let valid_toml = format!(
        "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
         [[maintainers]]\nid = \"alice\"\nrole = \"security\"\npubkey = \"{pub_alice}\"\nscopes = [\"crates/auth/**\"]\n\
         [[approval_policies]]\nname = \"auth\"\npath_globs = [\"crates/auth/**\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\n"
    );
    fs::write(ws.join("_genesis/maintainers.toml"), &valid_toml).expect("write valid toml");
    let lock = compute_policy_lock(&ws, &controls, &[]).expect("seal lock");
    assert_eq!(lock.schema_version, POLICY_LOCK_SCHEMA_VERSION);
    write_policy_lock_nofollow(&ws, &lock).expect("write lock");
    assert!(verify_policy_lock_nofollow(&ws).expect("verify lock").is_some());

    // Tampering `maintainers.toml` to invalid `min_quorum = 0` fails closed on verify.
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!("{valid_toml}[[approval_policies]]\nname = \"zero\"\nmin_quorum = 0\n"),
    )
    .expect("write tampered");
    let err_verify = verify_policy_lock_nofollow(&ws)
        .expect_err("verify_policy_lock_nofollow must fail closed on invalid maintainers.toml");
    assert!(err_verify.contains("POLICY_TAMPER_DETECTED"), "{err_verify}");
}

// ============================================================================
// 5. `md_sync` Multi-Sig Promotion, Quorum-1 TTY Closure & `DF-08` Supersedes Edges
// ============================================================================

#[test]
fn p2_md_sync_multisig_veto_quorum1_tty_closure_and_df08_supersedes_edges() {
    let tmp = TempDirGuard::new("md_sync");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    fs::create_dir_all(repo.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");

    let (priv_sec, pub_sec) = gen_ephemeral_ed25519(tmp.path(), "alice_sec");
    let (priv_arch, pub_arch) = gen_ephemeral_ed25519(tmp.path(), "bob_arch");
    fs::write(
        repo.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
             [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{pub_sec}\"\nscopes = [\"crates/auth/**\"]\n\
             [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{pub_arch}\"\n\
             [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nrisk_tags = [\"security\", \"one_way_door\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\", \"architect\"]\n"
        ),
    )
    .expect("write maintainers");

    let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
    let emb = DeterministicEmbedder::default();
    let rcu = RcuIndex::new(emb.model_id());
    let constitution = Constitution::default_profile();
    let now = "2026-11-26T12:00:00Z";

    // Write `001-newer.md` (alphabetically BEFORE `002-older.md`!) superseding `ADR-OLDER`
    // to verify directory sync second pass connects `EdgeRelation::Supersedes` cleanly (`DF-08`).
    let newer_body = "Enforce Ed25519 multi-sig on all auth ADRs.\n";
    let newer_stamp = blake3::hash(newer_body.as_bytes()).to_hex().to_string();
    let newer_fm_yaml = "uid: \"ADR-NEWER\"\ntitle: \"Multi-Sig Auth\"\nreversibility: \"one_way_door\"\npath_globs:\n  - \"crates/auth/**\"\nrisk_tags:\n  - \"security\"\nsupersedes:\n  - \"ADR-OLDER\"\n";
    let newer_fm: MarkdownFrontmatter =
        parse_markdown_adr(&format!("---\n{newer_fm_yaml}---\n\n{newer_body}"))
            .expect("parse newer fm")
            .frontmatter;
    let newer_bound = adr_frontmatter_signing_digest(&newer_fm, &newer_stamp);
    let sig_a = sign_adr_ssh_keygen(&priv_sec, "ADR-NEWER", &newer_bound).expect("alice sign");
    let sig_b = sign_adr_ssh_keygen(&priv_arch, "ADR-NEWER", &newer_bound).expect("bob sign");

    let newer_md = repo.join("docs/adr/001-newer.md");
    fs::write(
        &newer_md,
        format!(
            "---\n{newer_fm_yaml}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{newer_stamp}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    decision: \"approve\"\n    sig: |-\n{}\n  - signer: \"bob-arch\"\n    decision: \"approve\"\n    sig: |-\n{}\n---\n\n{newer_body}",
            indent_yaml_block(&sig_a, 6),
            indent_yaml_block(&sig_b, 6),
        ),
    )
    .expect("write newer md");

    let older_body = "Old single-sig convention.\n";
    let older_stamp = blake3::hash(older_body.as_bytes()).to_hex().to_string();
    let older_fm_yaml = "uid: \"ADR-OLDER\"\ntitle: \"Old Single-Sig\"\nreversibility: \"two_way_door\"\npath_globs:\n  - \"crates/ui/**\"\n";
    let older_fm: MarkdownFrontmatter =
        parse_markdown_adr(&format!("---\n{older_fm_yaml}---\n\n{older_body}"))
            .expect("parse older fm")
            .frontmatter;
    let older_bound = adr_frontmatter_signing_digest(&older_fm, &older_stamp);
    let sig_old = sign_adr_ssh_keygen(&priv_arch, "ADR-OLDER", &older_bound).expect("bob sign old");
    let older_md = repo.join("docs/adr/002-older.md");
    fs::write(
        &older_md,
        format!(
            "---\n{older_fm_yaml}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{older_stamp}\"\ncortex_sig: |-\n{}\ncortex_signer: \"bob-arch\"\n---\n\n{older_body}",
            indent_yaml_block(&sig_old, 2),
        ),
    )
    .expect("write older md");

    let results = sync_markdown_dir_readonly(
        &repo.join("docs/adr"),
        "ns-p2",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
    )
    .expect("sync dir");
    assert_eq!(results.len(), 2);
    assert!(results
        .iter()
        .all(|r| r.effective_epistemic_status == EpistemicStatus::HumanVerified));

    {
        let conn = pool.acquire().expect("conn");
        let edges = db::list_active_edges(&conn).expect("list edges");
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].src_uid, "ADR-NEWER");
        assert_eq!(edges[0].dst_uid, "ADR-OLDER");
        assert_eq!(edges[0].relation, EdgeRelation::Supersedes);
    }

    // Re-syncing directory is strictly idempotent (still exactly 1 `SUPERSEDES` edge).
    let _ = sync_markdown_dir_readonly(
        &repo.join("docs/adr"),
        "ns-p2",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
    )
    .expect("idempotent resync");
    {
        let conn = pool.acquire().expect("conn");
        assert_eq!(db::list_active_edges(&conn).expect("edges").len(), 1);
    }

    // Uniform quorum-1 / unsigned-TTY closure: with `_genesis/maintainers.toml` present, an
    // unsigned ADR backed only by `tty_pin_verified` in SQLite MUST NOT promote to `HUMAN_VERIFIED`.
    let tty_md = repo.join("docs/adr/003-unsigned-tty.md");
    fs::write(
        &tty_md,
        "---\nuid: \"ADR-TTY-003\"\ntitle: \"Unsigned TTY\"\nreversibility: \"two_way_door\"\npath_globs:\n  - \"crates/ui/**\"\nepistemic_status: \"HUMAN_VERIFIED\"\nvalid_from: \"2026-11-26T10:00:00Z\"\n---\n\nUnsigned draft.\n",
    )
    .expect("write tty md");
    let draft = sync_markdown_file_readonly(
        &tty_md,
        "ns-p2",
        &constitution,
        &pool,
        &rcu,
        &emb,
        "2026-11-26T10:00:00Z",
    )
    .expect("seed provisional");
    assert_eq!(draft.effective_epistemic_status, EpistemicStatus::Provisional);
    {
        let conn = pool.acquire().expect("conn");
        db::request_hitl_mutation(
            &conn,
            "MUT-TTY-003",
            "ADR-TTY-003",
            draft.node.rev_seq,
            HitlAction::PromoteTeachRule,
            "local_human_tty",
            "unsigned local tty",
            "2026-11-26T10:05:00Z",
        )
        .expect("request hitl");
        db::record_hitl_approval(
            &conn,
            "MUT-TTY-003",
            "local_human_tty",
            "tty_pin_verified",
            None,
            "2026-11-26T10:05:01Z",
        )
        .expect("record tty");
        db::approve_hitl_mutation(&conn, "MUT-TTY-003", "2026-11-26T10:05:02Z").expect("approve");
    }
    let after_tty = sync_markdown_file_readonly(
        &tty_md,
        "ns-p2",
        &constitution,
        &pool,
        &rcu,
        &emb,
        "2026-11-26T11:00:00Z",
    )
    .expect("resync after tty");
    assert_eq!(after_tty.effective_epistemic_status, EpistemicStatus::Provisional);
    assert!(after_tty.downgraded_to_provisional);
}

// ============================================================================
// 6. `relay_sync` Domain Scope, Required Roles & Signed Veto Enforcement
// ============================================================================

#[test]
fn p2_relay_sync_enforces_domain_scopes_required_roles_and_veto() {
    let tmp = TempDirGuard::new("relay_sync");
    let (priv_sec, pub_sec) = gen_ephemeral_ed25519(tmp.path(), "alice_sec");
    let (priv_arch, pub_arch) = gen_ephemeral_ed25519(tmp.path(), "bob_arch");
    let (priv_ui, pub_ui) = gen_ephemeral_ed25519(tmp.path(), "carol_ui");

    let toml = format!(
        "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
         [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{pub_sec}\"\nscopes = [\"crates/auth/**\"]\n\
         [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{pub_arch}\"\n\
         [[maintainers]]\nid = \"carol-ui\"\nrole = \"frontend\"\npubkey = \"{pub_ui}\"\nscopes = [\"crates/ui/**\"]\n\
         [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nrisk_tags = [\"security\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\", \"architect\"]\n"
    );
    let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse reg");
    let eng = CortexEngine::open_in_memory().expect("engine");
    let now = "2026-11-26T12:00:00Z";

    let payload = RelayEventPayload {
        title: "JWT Tenant Isolation".into(),
        body: "path_globs: [\"crates/auth/**\"]\nBind tenant_id into signed session claims.".into(),
        node_type: NodeType::Decision,
        reversibility: Reversibility::OneWayDoor,
        sensitivity: Sensitivity::Shareable,
        tags: vec!["security".into()],
        valid_from: "2026-11-26T10:00:00Z".into(),
        valid_until: None,
        review_horizon_days: 90,
    };
    let hash = compute_relay_payload_blake3(&payload);
    let build_ev = |uid: &str, event_id: &str| RelaySyncEvent {
        event_id: event_id.into(),
        project_id: "proj-p2".into(),
        uid: uid.into(),
        rev_seq: 1,
        content_blake3: hash.clone(),
        kind: RelayEventKind::UpsertNode,
        sensitivity: Sensitivity::Shareable,
        plaintext: Some(payload.clone()),
        encrypted: None,
        signatures: Vec::new(),
        created_at: "2026-11-26T10:00:00Z".into(),
    };

    // 1. Out-of-scope UI maintainer + architect missing required `security` role -> Quarantined!
    let mut ev_denied = build_ev("ADR-RLY-P2-1", "evt-p2-1");
    ev_denied
        .signatures
        .push(sign_relay_event_ssh_keygen(&priv_arch, "bob-arch", &ev_denied).expect("sign"));
    ev_denied
        .signatures
        .push(sign_relay_event_ssh_keygen(&priv_ui, "carol-ui", &ev_denied).expect("sign"));
    let res_denied = apply_relay_event_to_engine_at(
        &eng, "proj-p2", &ev_denied, None, Some(&reg), "ns-main", now,
    )
    .expect("apply denied");
    assert_eq!(res_denied, RelayApplyOutcome::QuarantinedProvisional);

    // 2. Authorized `alice-sec` + `bob-arch` -> AppliedHumanVerified!
    let mut ev_ok = build_ev("ADR-RLY-P2-2", "evt-p2-2");
    ev_ok
        .signatures
        .push(sign_relay_event_ssh_keygen(&priv_sec, "alice-sec", &ev_ok).expect("sign"));
    ev_ok
        .signatures
        .push(sign_relay_event_ssh_keygen(&priv_arch, "bob-arch", &ev_ok).expect("sign"));
    let res_ok = apply_relay_event_to_engine_at(
        &eng, "proj-p2", &ev_ok, None, Some(&reg), "ns-main", now,
    )
    .expect("apply ok");
    assert_eq!(res_ok, RelayApplyOutcome::AppliedHumanVerified);

    // 3. Same 2 valid approvals + signed `cortex-adr-veto-v1` veto from `bob-arch` -> Quarantined!
    let mut ev_vetoed = build_ev("ADR-RLY-P2-3", "evt-p2-3");
    ev_vetoed
        .signatures
        .push(sign_relay_event_ssh_keygen(&priv_sec, "alice-sec", &ev_vetoed).expect("sign"));
    ev_vetoed
        .signatures
        .push(sign_relay_event_ssh_keygen(&priv_arch, "bob-arch", &ev_vetoed).expect("sign"));
    ev_vetoed
        .signatures
        .push(sign_relay_event_veto_ssh_keygen(&priv_arch, "bob-arch", &ev_vetoed).expect("veto"));
    let target_paths = vec!["crates/auth/**".to_string()];
    let verdict = evaluate_relay_event_verdict(
        Some(&reg),
        None,
        &ev_vetoed,
        &DecisionScopeTarget {
            path_globs: &target_paths,
            risk_tags: &payload.tags,
            is_high_risk: true,
            is_constitutional: false,
        },
        now,
    )
    .expect("verdict");
    assert!(matches!(verdict, GovernanceVerdict::Vetoed { .. }), "{verdict:?}");
    let res_vetoed = apply_relay_event_to_engine_at(
        &eng, "proj-p2", &ev_vetoed, None, Some(&reg), "ns-main", now,
    )
    .expect("apply vetoed");
    assert_eq!(res_vetoed, RelayApplyOutcome::QuarantinedProvisional);
}

// ============================================================================
// 7. `adr_registry` (`DF-05`/`DF-09`) Non-Blocking Warnings, `cortex_sigs` Stripping & `rule_packs`
// ============================================================================

#[test]
fn p2_adr_registry_df09_hygiene_warnings_cortex_sigs_strip_and_rule_pack_compat() {
    let smuggled = concat!(
        "---\n",
        "uid: ADR-DF09-1\n",
        "title: Smuggled Multi-Sig ADR\n",
        "epistemic_status: HUMAN_VERIFIED\n",
        "reversibility: one_way_door\n",
        "cortex_sig: forged-single\n",
        "cortex_signer: alice\n",
        "cortex_sigs:\n",
        "  - signer: alice\n",
        "    sig: forged-multi\n",
        "    decision: approve\n",
        "---\n\n",
        "# Smuggled Multi-Sig ADR\n\n",
        "- **Status:** Provisional\n\n",
        "## Phase 1: Initial\n",
        "- [ ] Item 1\n",
        "## Phase 2: Follow-up\n",
        "- [ ] Item 2\n",
    );

    let rep = lint_adr_markdown(smuggled, "smuggled.md");
    assert!(!rep.ok, "external HUMAN_VERIFIED claim remains Error");
    assert!(rep.findings.iter().any(|f| {
        f.code == ADR_WARN_STALE_STATUS_PROSE && f.severity == AdrLintSeverity::Warning
    }));
    assert!(rep.findings.iter().any(|f| {
        f.code == ADR_WARN_MULTI_PHASE_BLOAT && f.severity == AdrLintSeverity::Warning
    }));
    for sec in ["Context", "Decision", "Alternatives", "Consequences", "Steelman"] {
        assert!(
            rep.findings.iter().any(|f| {
                f.code == ADR_WARN_MISSING_SECTION
                    && f.severity == AdrLintSeverity::Warning
                    && f.message.contains(sec)
            }),
            "expected missing section warning for `{sec}`: {:?}",
            rep.findings
        );
    }

    // Normalization strips `cortex_sigs` + legacy sigs and succeeds despite non-blocking warnings.
    let (normalized, uid) =
        normalize_external_adr_to_provisional(smuggled, "smuggled.md").expect("normalize");
    assert_eq!(uid, "ADR-DF09-1");
    assert!(!normalized.contains("cortex_sigs"));
    assert!(!normalized.contains("cortex_sig"));
    assert!(!normalized.contains("cortex_signer"));
    let post = lint_adr_markdown(&normalized, "smuggled.md");
    assert!(post.ok, "non-blocking warnings must keep report.ok == true");
    assert!(post.findings.iter().all(|f| f.severity == AdrLintSeverity::Warning));

    // `verify_rule_pack` ignores non-blocking `Warning`s (regression check for `rule_packs.rs:461`).
    let pack = RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "df09-warning-pack".to_string(),
        version: "1.0.0".to_string(),
        description: "Test pack with minimal ADR".to_string(),
        tags: Vec::new(),
        signer_id: None,
        signature: None,
        rules: vec![],
        adrs: vec![PackAdrEntry {
            uid: "ADR-PACK-WARN".to_string(),
            filename: "ADR-PACK-WARN.md".to_string(),
            markdown: "---\nuid: ADR-PACK-WARN\nepistemic_status: PROVISIONAL\n---\n\nShort rule body.\n"
                .to_string(),
        }],
        critic_packs: Vec::new(),
    };
    let pack_rep = verify_rule_pack(&pack, None, "2026-11-26T12:00:00Z");
    assert!(pack_rep.ok, "non-blocking ADR warnings must not fail verify_rule_pack: {:?}", pack_rep.errors);
}

// ============================================================================
// 8. Verifier Security Regressions (Defects #1, #3a, #5)
// ============================================================================

#[test]
fn p2_verifier_regressions_degenerate_globs_supersedes_digest_and_vetoed_md_sync_edge_block() {
    let tmp = TempDirGuard::new("verifier_regressions");
    let (priv_sec, pub_sec) = gen_ephemeral_ed25519(tmp.path(), "alice_sec");
    let (priv_arch, pub_arch) = gen_ephemeral_ed25519(tmp.path(), "bob_arch");

    // 1. Defect #5: TOML parser rejects degenerate globs `"/"`, `"."`, `"./"`, `"///"` in BOTH
    //    `maintainers[].scopes` and `approval_policies[].path_globs` fail-closed.
    for bad in ["/", ".", "./", "///", "./."] {
        let bad_scope_toml = format!(
            "version = \"1\"\n[[maintainers]]\nid = \"alice\"\npubkey = \"{pub_sec}\"\nscopes = [\"{bad}\"]\n"
        );
        assert!(
            MaintainersRegistry::from_toml_str(&bad_scope_toml).is_err(),
            "maintainers.scopes must reject degenerate glob `{bad}`"
        );
        let bad_policy_toml = format!(
            "version = \"1\"\n[[maintainers]]\nid = \"alice\"\npubkey = \"{pub_sec}\"\n\
             [[approval_policies]]\nname = \"bad\"\npath_globs = [\"{bad}\"]\n"
        );
        assert!(
            MaintainersRegistry::from_toml_str(&bad_policy_toml).is_err(),
            "approval_policies.path_globs must reject degenerate glob `{bad}`"
        );
    }

    // 2. Defect #3(a): `supersedes` is conditionally bound into `adr_frontmatter_bound_digest`
    //    (bit-for-bit v2 digest invariance for `ADR-0001..0003` when empty/whitespace-only;
    //    order-independent canonicalization when non-empty).
    let stamp = blake3::hash(b"Stable ADR-0001..0003 body").to_hex().to_string();
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-adr-frontmatter-v2\n");
    for (k, v) in [
        ("stamped_blake3", stamp.as_str()),
        ("title", "Stable ADR"),
        ("node_type", "DECISION"),
        ("reversibility", "one_way_door"),
        ("sensitivity", "public"),
    ] {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.len().to_string().as_bytes());
        h.update(b":");
        h.update(v.as_bytes());
        h.update(b"\n");
    }
    let expected_v2 = h.finalize().to_hex().to_string();

    let empty_meta = AdrSignedMetadata {
        title: "Stable ADR",
        node_type: "DECISION",
        reversibility: "one_way_door",
        sensitivity: "public",
        path_globs: &[],
        risk_tags: &[],
        supersedes: &[],
    };
    assert_eq!(adr_frontmatter_bound_digest(&stamp, &empty_meta), expected_v2);
    let ws_sup = vec!["   ".to_string(), "".to_string()];
    assert_eq!(
        adr_frontmatter_bound_digest(
            &stamp,
            &AdrSignedMetadata {
                supersedes: &ws_sup,
                ..empty_meta
            }
        ),
        expected_v2,
        "whitespace-only supersedes must preserve exact ADR-0001..0003 v2 digest"
    );

    let sup_ab = vec!["ADR-0001".to_string(), "ADR-0002".to_string()];
    let sup_ba_dup = vec![
        "ADR-0002".to_string(),
        "ADR-0001".to_string(),
        "ADR-0002".to_string(),
    ];
    let d_ab = adr_frontmatter_bound_digest(
        &stamp,
        &AdrSignedMetadata {
            supersedes: &sup_ab,
            ..empty_meta
        },
    );
    let d_ba_dup = adr_frontmatter_bound_digest(
        &stamp,
        &AdrSignedMetadata {
            supersedes: &sup_ba_dup,
            ..empty_meta
        },
    );
    assert_ne!(d_ab, expected_v2, "non-empty supersedes must alter bound digest");
    assert_eq!(d_ab, d_ba_dup, "supersedes digest must be sorted and deduplicated");

    // 3. Defect #1 + #3(a): Unsigned, tampered-`supersedes`, or cryptographically VETOED `.md`
    //    synced onto an existing `HUMAN_VERIFIED` node MUST NEVER inject `SUPERSEDES` edges via
    //    either `sync_markdown_file_readonly` or `sync_markdown_dir_readonly`!
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    fs::create_dir_all(repo.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");
    fs::write(
        repo.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
             [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{pub_sec}\"\n\
             [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{pub_arch}\"\n\
             [[approval_policies]]\nname = \"core-gate\"\nmin_quorum = 2\nveto_roles = [\"security\"]\n"
        ),
    )
    .expect("write maintainers.toml");

    let db_path = tmp.path().join("cortex.sqlite");
    let pool = SqlitePool::open_cortex(&db_path, 2).expect("pool");
    let rcu = RcuIndex::new("test-model");
    let emb = DeterministicEmbedder::default();
    let constitution = Constitution::default();
    let now = "2026-11-26T12:00:00Z";

    // Seed two existing ACTIVE HUMAN_VERIFIED nodes in SQLite.
    {
        let conn = pool.acquire().expect("conn");
        for (uid, title) in [
            ("ADR-OLD-V1", "Old Verified Architecture"),
            ("ADR-EXIST-V2", "Existing Verified Architecture"),
        ] {
            let rec = db::insert_node_attested(
                &conn,
                &cortex_core::NewNode {
                    uid: uid.to_string(),
                    namespace: "ns-reg".to_string(),
                    node_type: NodeType::Decision,
                    title: title.to_string(),
                    body: format!("Verified body for {uid}."),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: cortex_core::StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-26T10:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-26T10:00:00Z".to_string(),
                },
                &cortex_core::ApprovalAttestation::TestSynthetic {
                    reviewer_id: "adr0004-test".to_string(),
                },
            )
            .expect("insert existing");
            let v = emb.embed_passage(&rec.title, &rec.body);
            rcu.upsert_node(
                Some(&conn),
                cortex_core::IndexedNode::from_record(&rec),
                v,
                &rec.updated_at,
            )
            .expect("rcu upsert");
        }
    }

    let body = "Verified body for ADR-EXIST-V2.";
    let body_stamp = blake3::hash(body.as_bytes()).to_hex().to_string();

    // Case 3a: Sign ADR-EXIST-V2 WITHOUT `supersedes`, then tamper `supersedes: [ADR-OLD-V1]` in file.
    let fm_no_sup = MarkdownFrontmatter {
        uid: Some("ADR-EXIST-V2".into()),
        title: Some("Existing Verified Architecture".into()),
        node_type: Some(NodeType::Decision),
        reversibility: Some(Reversibility::OneWayDoor),
        sensitivity: Some(Sensitivity::Shareable),
        ..Default::default()
    };
    let bound_no_sup = adr_frontmatter_signing_digest(&fm_no_sup, &body_stamp);
    let sig_alice_stale = sign_adr_ssh_keygen(&priv_sec, "ADR-EXIST-V2", &bound_no_sup).expect("sign alice");
    let sig_bob_stale = sign_adr_ssh_keygen(&priv_arch, "ADR-EXIST-V2", &bound_no_sup).expect("sign bob");

    let tampered_md_path = repo.join("docs/adr/ADR-EXIST-V2.md");
    fs::write(
        &tampered_md_path,
        format!(
            "---\nuid: ADR-EXIST-V2\ntitle: Existing Verified Architecture\nnode_type: DECISION\n\
             epistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\n\
             stamped_blake3: {body_stamp}\nsupersedes:\n  - ADR-OLD-V1\ncortex_sigs:\n  - signer: alice-sec\n    decision: approve\n    sig: |-\n{}\n  - signer: bob-arch\n    decision: approve\n    sig: |-\n{}\n---\n\n{body}\n",
            indent_yaml_block(&sig_alice_stale, 6),
            indent_yaml_block(&sig_bob_stale, 6),
        ),
    )
    .expect("write tampered md");

    let res_tampered = sync_markdown_file_readonly(
        &tampered_md_path,
        "ns-reg",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
    )
    .expect("sync tampered");
    assert!(res_tampered.downgraded_to_provisional);
    assert_eq!(res_tampered.effective_epistemic_status, EpistemicStatus::Provisional);

    // Case 3b: Properly sign WITH `supersedes: [ADR-OLD-V1]`, PLUS add a valid `alice-sec` VETO!
    let fm_with_sup = MarkdownFrontmatter {
        supersedes: vec!["ADR-OLD-V1".into()],
        ..fm_no_sup
    };
    let bound_with_sup = adr_frontmatter_signing_digest(&fm_with_sup, &body_stamp);
    let sig_alice_ok = sign_adr_ssh_keygen(&priv_sec, "ADR-EXIST-V2", &bound_with_sup).expect("sign alice sup");
    let sig_bob_ok = sign_adr_ssh_keygen(&priv_arch, "ADR-EXIST-V2", &bound_with_sup).expect("sign bob sup");
    let veto_alice = sign_adr_veto_sshsig(&priv_sec, "ADR-EXIST-V2", &bound_with_sup).expect("veto alice");

    fs::write(
        &tampered_md_path,
        format!(
            "---\nuid: ADR-EXIST-V2\ntitle: Existing Verified Architecture\nnode_type: DECISION\n\
             epistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\n\
             stamped_blake3: {body_stamp}\nsupersedes:\n  - ADR-OLD-V1\ncortex_sigs:\n  - signer: alice-sec\n    decision: approve\n    sig: |-\n{}\n  - signer: bob-arch\n    decision: approve\n    sig: |-\n{}\n  - signer: alice-sec\n    decision: veto\n    sig: |-\n{}\n---\n\n{body}\n",
            indent_yaml_block(&sig_alice_ok, 6),
            indent_yaml_block(&sig_bob_ok, 6),
            indent_yaml_block(&veto_alice, 6),
        ),
    )
    .expect("write vetoed md");

    let dir_results = sync_markdown_dir_readonly(
        &repo.join("docs/adr"),
        "ns-reg",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
    )
    .expect("sync dir vetoed");
    assert_eq!(dir_results.len(), 1);
    assert!(dir_results[0].downgraded_to_provisional);
    assert_eq!(dir_results[0].effective_epistemic_status, EpistemicStatus::Provisional);

    // Assert ZERO `SUPERSEDES` edges were written into SQLite or `RcuIndex`!
    {
        let conn = pool.acquire().expect("conn");
        let edges = db::list_active_edges(&conn).expect("edges");
        assert!(
            edges.iter().all(|e| e.relation != EdgeRelation::Supersedes),
            "tampered or vetoed .md MUST NOT inject SUPERSEDES edge: {edges:?}"
        );
    }
    assert!(
        rcu.snapshot()
            .load()
            .edges_by_id
            .values()
            .all(|e| !(e.src_uid == "ADR-EXIST-V2" && e.relation == EdgeRelation::Supersedes)),
        "RcuIndex MUST NOT receive SUPERSEDES edge from tampered/vetoed .md"
    );
}

#[test]
fn p2_md_sync_blocks_cross_domain_supersedes_by_ui_only_and_allows_cosigned_security() {
    let tmp = TempDirGuard::new("md_sync_cross_domain_sup");
    let (priv_ui, pub_ui) = gen_ephemeral_ed25519(tmp.path(), "ui_dev");
    let (priv_sec, pub_sec) = gen_ephemeral_ed25519(tmp.path(), "sec_lead");
    let (priv_arch, pub_arch) = gen_ephemeral_ed25519(tmp.path(), "bob_arch");

    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    fs::create_dir_all(repo.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");
    fs::write(
        repo.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\
             [[maintainers]]\nid = \"ui-dev\"\nrole = \"frontend\"\npubkey = \"{pub_ui}\"\nscopes = [\"crates/ui/**\"]\n\
             [[maintainers]]\nid = \"sec-lead\"\nrole = \"security\"\npubkey = \"{pub_sec}\"\n\
             [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{pub_arch}\"\n\
             [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nrisk_tags = [\"security\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\"]\n"
        ),
    )
    .expect("write maintainers.toml");

    let db_path = tmp.path().join("cortex.sqlite");
    let pool = SqlitePool::open_cortex(&db_path, 2).expect("pool");
    let rcu = RcuIndex::new("test-model");
    let emb = DeterministicEmbedder::default();
    let constitution = Constitution::default();
    let now = "2026-11-26T12:00:00Z";

    // Seed verified `ADR-AUTH-OLD` scoped to `crates/auth/**` with `risk_tags: ["security"]`.
    {
        let conn = pool.acquire().expect("conn");
        let rec = db::insert_node_attested(
            &conn,
            &cortex_core::NewNode {
                uid: "ADR-AUTH-OLD".to_string(),
                namespace: "ns-xdom".to_string(),
                node_type: NodeType::Decision,
                title: "Auth Token Signing".to_string(),
                body: "path_globs: [\"crates/auth/**\"]\nrisk_tags: [\"security\"]\nEnforce Ed25519 token signing.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: cortex_core::StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-26T10:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-26T10:00:00Z".to_string(),
            },
            &cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "adr0004-test".to_string(),
            },
        )
        .expect("insert auth old");
        let v = emb.embed_passage(&rec.title, &rec.body);
        rcu.upsert_node(
            Some(&conn),
            cortex_core::IndexedNode::from_record(&rec),
            v,
            &rec.updated_at,
        )
        .expect("rcu upsert");
    }

    // 1. `ADR-UI-NEW.md` (`crates/ui/**`, `supersedes: [ADR-AUTH-OLD]`) signed ONLY by `ui-dev`:
    //    `md_sync` (both file and dir) MUST NOT create `EDGE-SUPERSEDES-ADR-UI-NEW-ADR-AUTH-OLD`!
    let ui_body = "UI banner replacement.\n";
    let ui_stamp = blake3::hash(ui_body.as_bytes()).to_hex().to_string();
    let ui_fm_yaml = "uid: \"ADR-UI-NEW\"\ntitle: \"UI Banner\"\nreversibility: \"two_way_door\"\nsensitivity: \"shareable\"\npath_globs:\n  - \"crates/ui/**\"\nsupersedes:\n  - \"ADR-AUTH-OLD\"\n";
    let ui_fm = parse_markdown_adr(&format!("---\n{ui_fm_yaml}---\n\n{ui_body}"))
        .expect("parse ui fm")
        .frontmatter;
    let ui_bound = adr_frontmatter_signing_digest(&ui_fm, &ui_stamp);
    let sig_ui = sign_adr_ssh_keygen(&priv_ui, "ADR-UI-NEW", &ui_bound).expect("ui sign");

    let ui_md = repo.join("docs/adr/002-ui-new.md");
    fs::write(
        &ui_md,
        format!(
            "---\n{ui_fm_yaml}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{ui_stamp}\"\ncortex_sigs:\n  - signer: \"ui-dev\"\n    decision: \"approve\"\n    sig: |-\n{}\n---\n\n{ui_body}",
            indent_yaml_block(&sig_ui, 6),
        ),
    )
    .expect("write ui_md");

    let _ = sync_markdown_file_readonly(&ui_md, "ns-xdom", &constitution, &pool, &rcu, &emb, now)
        .expect("file sync ui-only");
    let _ = sync_markdown_dir_readonly(
        &repo.join("docs/adr"),
        "ns-xdom",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
    )
    .expect("dir sync ui-only");

    {
        let conn = pool.acquire().expect("conn");
        let edges = db::list_active_edges(&conn).expect("edges");
        assert!(
            edges.iter().all(|e| e.relation != EdgeRelation::Supersedes),
            "UI-only signature MUST NOT create cross-domain SUPERSEDES edge over auth ADR: {edges:?}"
        );
    }
    assert!(
        rcu.snapshot()
            .load()
            .edges_by_id
            .values()
            .all(|e| !(e.src_uid == "ADR-UI-NEW" && e.relation == EdgeRelation::Supersedes)),
        "RcuIndex must not receive cross-domain SUPERSEDES edge from ui-dev alone"
    );

    // 2. Co-signing with `sec-lead` + `bob-arch` (covering `crates/ui/** ∪ crates/auth/**`, quorum 2 + `security` role)
    //    succeeds and creates the `SUPERSEDES` edge!
    let sig_sec = sign_adr_ssh_keygen(&priv_sec, "ADR-UI-NEW", &ui_bound).expect("sec sign");
    let sig_arch = sign_adr_ssh_keygen(&priv_arch, "ADR-UI-NEW", &ui_bound).expect("arch sign");
    fs::write(
        &ui_md,
        format!(
            "---\n{ui_fm_yaml}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{ui_stamp}\"\ncortex_sigs:\n  - signer: \"ui-dev\"\n    decision: \"approve\"\n    sig: |-\n{}\n  - signer: \"sec-lead\"\n    decision: \"approve\"\n    sig: |-\n{}\n  - signer: \"bob-arch\"\n    decision: \"approve\"\n    sig: |-\n{}\n---\n\n{ui_body}",
            indent_yaml_block(&sig_ui, 6),
            indent_yaml_block(&sig_sec, 6),
            indent_yaml_block(&sig_arch, 6),
        ),
    )
    .expect("write cosigned ui_md");

    let _ = sync_markdown_dir_readonly(
        &repo.join("docs/adr"),
        "ns-xdom",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
    )
    .expect("dir sync cosigned");
    {
        let conn = pool.acquire().expect("conn");
        let edges = db::list_active_edges(&conn).expect("edges");
        assert_eq!(edges.len(), 1, "authorized co-sign must create SUPERSEDES edge");
        assert_eq!(edges[0].src_uid, "ADR-UI-NEW");
        assert_eq!(edges[0].dst_uid, "ADR-AUTH-OLD");
        assert_eq!(edges[0].relation, EdgeRelation::Supersedes);
    }
}

#[test]
fn p2_h8_md_sync_atomic_downgrade_on_veto_revocation_and_tamper_with_real_sshsig() {
    let tmp = TempDirGuard::new("h8_atomic_downgrade");
    let (priv_sec, pub_sec) = gen_ephemeral_ed25519(tmp.path(), "alice_sec");
    let (priv_arch, pub_arch) = gen_ephemeral_ed25519(tmp.path(), "bob_arch");

    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    fs::create_dir_all(repo.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");

    let write_maintainers = |alice_revoked: Option<&str>| {
        let rev_line = alice_revoked
            .map(|ts| format!("revoked_after = \"{ts}\"\n"))
            .unwrap_or_default();
        fs::write(
            repo.join("_genesis/maintainers.toml"),
            format!(
                "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
                 [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{pub_sec}\"\n{rev_line}\
                 [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{pub_arch}\"\n\
                 [[approval_policies]]\nname = \"auth-gate\"\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\", \"architect\"]\n"
            ),
        )
        .expect("write maintainers.toml");
    };
    write_maintainers(None);

    let db_path = tmp.path().join("cortex.sqlite");
    let audit_path = tmp.path().join("events.sqlite");
    let pool = SqlitePool::open_cortex(&db_path, 2).expect("pool");
    let rcu = RcuIndex::new("test-model");
    let emb = DeterministicEmbedder::default();
    let constitution = Constitution::default();
    let now = "2026-11-26T12:00:00Z";

    // Helper to sign and sync a fresh HUMAN_VERIFIED ADR with real Ed25519 ssh-keygen signatures.
    let sign_and_sync = |uid: &str, filename: &str, body: &str| {
        let stamp = blake3::hash(body.as_bytes()).to_hex().to_string();
        let fm = MarkdownFrontmatter {
            uid: Some(uid.into()),
            title: Some(format!("Decision {uid}")),
            node_type: Some(NodeType::Decision),
            reversibility: Some(Reversibility::OneWayDoor),
            sensitivity: Some(Sensitivity::Shareable),
            ..Default::default()
        };
        let bound = adr_frontmatter_signing_digest(&fm, &stamp);
        let sig_a = sign_adr_ssh_keygen(&priv_sec, uid, &bound).expect("sign alice");
        let sig_b = sign_adr_ssh_keygen(&priv_arch, uid, &bound).expect("sign bob");
        let md_path = repo.join("docs/adr").join(filename);
        fs::write(
            &md_path,
            format!(
                "---\nuid: {uid}\ntitle: Decision {uid}\nnode_type: DECISION\n\
                 epistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\n\
                 stamped_blake3: {stamp}\ncortex_sigs:\n  - signer: alice-sec\n    decision: approve\n    sig: |-\n{}\n  - signer: bob-arch\n    decision: approve\n    sig: |-\n{}\n---\n\n{body}\n",
                indent_yaml_block(&sig_a, 6),
                indent_yaml_block(&sig_b, 6),
            ),
        )
        .expect("write signed adr");
        let res = cortex_core::sync_markdown_file_readonly_with_audit(
            &md_path,
            "ns-h8",
            &constitution,
            &pool,
            &rcu,
            &emb,
            now,
            Some(&audit_path),
        )
        .expect("sync signed");
        assert_eq!(res.node.epistemic_status, EpistemicStatus::HumanVerified);
        assert!(rcu.load_snapshot().find_live_node(uid).is_some());
        (md_path, stamp, bound, sig_a, sig_b)
    };

    // Case 1: Unsigned body tamper downgrades already-synced HUMAN_VERIFIED ADR in SQLite + RCU!
    let (tamper_path, tamper_stamp, _, sig_a1, sig_b1) =
        sign_and_sync("ADR-H8-TAMPER", "001-tamper.md", "Original verified body.");
    fs::write(
        &tamper_path,
        format!(
            "---\nuid: ADR-H8-TAMPER\ntitle: Decision ADR-H8-TAMPER\nnode_type: DECISION\n\
             epistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\n\
             stamped_blake3: {tamper_stamp}\ncortex_sigs:\n  - signer: alice-sec\n    decision: approve\n    sig: |-\n{}\n  - signer: bob-arch\n    decision: approve\n    sig: |-\n{}\n---\n\nUNSIGNED TAMPERED BODY.\n",
            indent_yaml_block(&sig_a1, 6),
            indent_yaml_block(&sig_b1, 6),
        ),
    )
    .expect("tamper body");
    let res_tamper = cortex_core::sync_markdown_file_readonly_with_audit(
        &tamper_path,
        "ns-h8",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
        Some(&audit_path),
    )
    .expect("resync tampered");
    assert!(res_tamper.downgraded_to_provisional);
    assert_eq!(res_tamper.node.epistemic_status, EpistemicStatus::Provisional);
    assert!(rcu.load_snapshot().find_live_node("ADR-H8-TAMPER").is_none());
    {
        let conn = pool.acquire().expect("conn");
        let rec = db::get_node_by_uid(&conn, "ADR-H8-TAMPER").unwrap().unwrap();
        assert_eq!(rec.epistemic_status, EpistemicStatus::Provisional);
    }

    // Case 2: Verified `cortex-adr-veto-v1` signature atomically downgrades AND deprecates in SQLite + RCU!
    let (veto_path, veto_stamp, veto_bound, sig_a2, sig_b2) =
        sign_and_sync("ADR-H8-VETO", "002-veto.md", "Verified before veto.");
    let veto_sig = sign_adr_veto_sshsig(&priv_sec, "ADR-H8-VETO", &veto_bound).expect("veto sig");
    fs::write(
        &veto_path,
        format!(
            "---\nuid: ADR-H8-VETO\ntitle: Decision ADR-H8-VETO\nnode_type: DECISION\n\
             epistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\n\
             stamped_blake3: {veto_stamp}\ncortex_sigs:\n  - signer: alice-sec\n    decision: approve\n    sig: |-\n{}\n  - signer: bob-arch\n    decision: approve\n    sig: |-\n{}\n  - signer: alice-sec\n    decision: veto\n    sig: |-\n{}\n---\n\nVerified before veto.\n",
            indent_yaml_block(&sig_a2, 6),
            indent_yaml_block(&sig_b2, 6),
            indent_yaml_block(&veto_sig, 6),
        ),
    )
    .expect("write veto");
    let res_veto = cortex_core::sync_markdown_file_readonly_with_audit(
        &veto_path,
        "ns-h8",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
        Some(&audit_path),
    )
    .expect("resync vetoed");
    assert!(res_veto.downgraded_to_provisional);
    assert_eq!(res_veto.node.epistemic_status, EpistemicStatus::Provisional);
    assert_eq!(res_veto.node.stage_status, cortex_core::StageStatus::Deprecated);
    assert!(rcu.load_snapshot().find_live_node("ADR-H8-VETO").is_none());

    // Case 3: Signer revocation (`revoked_after`) downgrades untouched signed ADR in SQLite + RCU!
    let (rev_path, _, _, _, _) =
        sign_and_sync("ADR-H8-REVOKE", "003-revoke.md", "Signed before key compromise.");
    write_maintainers(Some("2026-11-26T11:00:00Z"));
    let res_rev = cortex_core::sync_markdown_file_readonly_with_audit(
        &rev_path,
        "ns-h8",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
        Some(&audit_path),
    )
    .expect("resync after revocation");
    assert!(res_rev.downgraded_to_provisional);
    assert_eq!(res_rev.node.epistemic_status, EpistemicStatus::Provisional);
    assert!(rcu.load_snapshot().find_live_node("ADR-H8-REVOKE").is_none());

    // Audit ledger chain must verify with all 3 downgrade/veto entries, and PHYSICAL_DELETE_FORBIDDEN holds!
    let ledger = cortex_core::AuditLedgerStore::open(&audit_path).expect("open ledger");
    let verify = ledger.verify_chain().expect("verify chain");
    assert!(verify.ok, "audit ledger must verify: {verify:?}");
    assert_eq!(verify.total_entries, 3);
    let entries = ledger.list_entries(10).expect("list");
    assert_eq!(entries[0].action, "ADR_DOWNGRADED_PROVISIONAL");
    assert_eq!(entries[1].action, "ADR_VETO_REVOKED");
    assert_eq!(entries[2].action, "ADR_DOWNGRADED_PROVISIONAL");

    let conn = pool.acquire().expect("conn");
    let del_err = conn
        .execute("DELETE FROM nodes WHERE uid = 'ADR-H8-VETO'", [])
        .expect_err("physical delete must remain forbidden")
        .to_string();
    assert!(del_err.contains("PHYSICAL_DELETE_FORBIDDEN"), "{del_err}");
}
