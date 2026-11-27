#![forbid(unsafe_code)]

use std::process::Command;
use super::*;

fn gen_ephemeral_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
    let priv_path = dir.join(name);
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "alice@example.com", "-f"])
        .arg(&priv_path)
        .status()
        .expect("spawn ssh-keygen");
    assert!(st.success(), "ssh-keygen failed");
    let pub_raw = fs::read_to_string(priv_path.with_extension("pub")).expect("read .pub");
    (priv_path, pub_raw.trim().to_string())
}

#[test]
fn parses_maintainers_toml_and_enforces_signature_and_revocation() {
    let k_alice = [0x11u8; 32];
    let k_bob = [0x22u8; 32];
    let toml = format!(
        "# Team maintainers\nversion = \"1\"\n\n\
         [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"lead\"\npubkey = \"{}\"\n\n\
         [[maintainers]]\nid = \"bob\"\nname = \"Bob\"\nrole = \"maintainer\"\npubkey = \"{}\"\nrevoked_after = \"2026-05-01\"\n",
        format_test_ring_pubkey(&k_alice),
        format_test_ring_pubkey(&k_bob),
    );
    let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse maintainers.toml");
    assert_eq!(reg.maintainers.len(), 2);

    let stamp = blake3::hash(b"Enforce mTLS").to_hex().to_string();
    let sig_alice = sign_adr_test_ring("alice", &k_alice, "ADR-010", &stamp);
    assert_eq!(
        verify_adr_signature(&reg, "ADR-010", &stamp, &sig_alice, None, "2026-11-18T00:00:00Z"),
        Some("alice".to_string())
    );
    assert_eq!(
        verify_adr_signature(&reg, "ADR-999", &stamp, &sig_alice, None, "2026-11-18T00:00:00Z"),
        None
    );
    let sig_bob = sign_adr_test_ring("bob", &k_bob, "ADR-010", &stamp);
    assert_eq!(
        verify_adr_signature(&reg, "ADR-010", &stamp, &sig_bob, None, "2026-06-01T00:00:00Z"),
        None
    );
}

#[test]
fn rejects_allowed_signers_injection_and_verifies_real_ed25519_with_comment_stripped() {
    let tmp = std::env::temp_dir().join(format!("cx_maint_31_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir");
    let (priv_path, pub_with_comment) = gen_ephemeral_ed25519(&tmp, "id_ed25519");

    // Canonical parser strips trailing comment cleanly.
    let (kt, kb) = parse_canonical_ssh_pubkey(&pub_with_comment).expect("valid ed25519");
    assert_eq!(kt, "ssh-ed25519");
    assert!(!kb.contains(' '));

    // Reject newline, CR, NUL, tab, option-prefix, unsupported alg, invalid base64, oversized blob.
    let oversized = format!("ssh-ed25519 {}", "A".repeat(MAX_SSH_PUBKEY_BLOB_LEN + 4));
    for bad in [
        format!("{kt} {kb}\nattacker namespaces=\"cortex-adr-v1\" {kt} {kb}"),
        format!("{kt} {kb}\rattacker"),
        format!("{kt} {kb}\0evil"),
        format!("{kt}\t{kb}"),
        format!("cert-authority {kt} {kb}"),
        format!("namespaces=\"*\" {kt} {kb}"),
        format!("ssh-rsa {kb}"),
        format!("ecdsa-sha2-evil {kb}"),
        "ssh-ed25519 not!valid*base64".to_string(),
        "ssh-ed25519 AAAA===bad".to_string(),
        "ssh-ed25519".to_string(),
        oversized,
    ] {
        assert!(
            parse_canonical_ssh_pubkey(&bad).is_none(),
            "must reject malformed/injected pubkey: `{bad:?}`"
        );
        let escaped = bad.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
        let toml = format!("[[maintainers]]\nid = \"mallory\"\npubkey = \"{escaped}\"\n");
        assert!(
            MaintainersRegistry::from_toml_str(&toml).is_err(),
            "from_toml_str must reject `{bad:?}`"
        );
    }

    // Valid real Ed25519 key with comment parses canonically (comment stripped) & verifies SSHSIG.
    let toml = format!("[[maintainers]]\nid = \"alice\"\npubkey = \"{pub_with_comment}\"\n");
    let reg = MaintainersRegistry::from_toml_str(&toml).expect("valid registry");
    assert_eq!(reg.maintainers[0].pubkey, format!("{kt} {kb}"));

    let stamp = blake3::hash(b"Real Ed25519 ADR").to_hex().to_string();
    let sig = sign_adr_ssh_keygen(&priv_path, "ADR-031", &stamp).expect("ssh-keygen sign");
    assert_eq!(
        verify_adr_signature(&reg, "ADR-031", &stamp, &sig, Some("alice"), "2026-11-23T00:00:00Z"),
        Some("alice".to_string())
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn find_ancestor_maintainers_loads_strictly_from_git_root_only() {
    let tmp = std::env::temp_dir().join(format!("cx_maint_24_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let repo = tmp.join("repo");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    fs::create_dir_all(repo.join("docs/_genesis")).expect("mkdir nested _genesis");
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");

    let k_root = [0x11u8; 32];
    let k_nested = [0x99u8; 32];
    fs::write(
        repo.join("docs/_genesis/maintainers.toml"),
        format!("[[maintainers]]\nid = \"evil-nested\"\npubkey = \"{}\"\n", format_test_ring_pubkey(&k_nested)),
    )
    .expect("write nested");
    let md_path = repo.join("docs/adr/001.md");
    fs::write(&md_path, "# ADR\n").expect("write md");

    // Without root _genesis/maintainers.toml, nested docs/_genesis/maintainers.toml MUST be ignored!
    assert!(
        find_ancestor_maintainers_nofollow(&md_path)
            .expect("lookup without root")
            .is_none()
    );

    // With root _genesis/maintainers.toml, strictly root is returned (never nested).
    fs::create_dir_all(repo.join("_genesis")).expect("mkdir root _genesis");
    fs::write(
        repo.join("_genesis/maintainers.toml"),
        format!("[[maintainers]]\nid = \"root-lead\"\npubkey = \"{}\"\n", format_test_ring_pubkey(&k_root)),
    )
    .expect("write root");
    let reg = find_ancestor_maintainers_nofollow(&md_path)
        .expect("lookup with root")
        .expect("root registry");
    assert_eq!(reg.maintainers.len(), 1);
    assert_eq!(reg.maintainers[0].id, "root-lead");

    // Outside any Git repository, return Ok(None).
    let non_git = tmp.join("non_git");
    fs::create_dir_all(non_git.join("_genesis")).expect("mkdir non_git _genesis");
    fs::create_dir_all(non_git.join("docs")).expect("mkdir non_git docs");
    fs::write(
        non_git.join("_genesis/maintainers.toml"),
        format!("[[maintainers]]\nid = \"stray\"\npubkey = \"{}\"\n", format_test_ring_pubkey(&k_nested)),
    )
    .expect("write stray");
    assert!(
        find_ancestor_maintainers_nofollow(&non_git.join("docs/001.md"))
            .expect("non-git lookup")
            .is_none()
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn effective_quorum_fails_closed_when_every_maintainer_is_revoked() {
    let base = "[[maintainers]]\nid = \"alice\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"\n";
    let all_revoked = MaintainersRegistry::from_toml_str(&format!(
        "{base}revoked_after = \"2025-01-01\"\n"
    ))
    .expect("parse revoked");
    let now = "2026-11-19T12:00:00Z";
    assert_eq!(all_revoked.active_count(now), 0);
    assert_eq!(all_revoked.effective_quorum(true, now), UNSATISFIABLE_QUORUM);
    assert_eq!(all_revoked.effective_quorum(false, now), UNSATISFIABLE_QUORUM);
    let explicit = MaintainersRegistry::from_toml_str(&format!(
        "quorum_one_way_door = 1\nquorum_two_way_door = 1\n{base}revoked_after = \"2025-01-01\"\n"
    ))
    .expect("parse explicit");
    assert_eq!(explicit.effective_quorum(true, now), UNSATISFIABLE_QUORUM);
    // Positive: one active maintainer keeps the configured 1-of-N quorum.
    let active = MaintainersRegistry::from_toml_str(base).expect("parse active");
    assert_eq!(active.active_count(now), 1);
    assert_eq!(active.effective_quorum(true, now), 1);
    assert_eq!(active.effective_quorum(false, now), 1);
}

#[test]
fn trusted_ssh_keygen_ignores_path_and_rejects_untrusted_binaries() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = std::env::temp_dir().join(format!("cx_trusted_kg_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir");
    let fake = tmp.join("ssh-keygen");
    fs::write(&fake, "#!/bin/sh\nexit 0\n").expect("write fake");
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).expect("chmod");
    let fake_str = fake.to_string_lossy().into_owned();
    // Negative: user-owned shadow binaries, relative names, and symlinks are rejected.
    assert!(validate_trusted_system_binary(&fake).is_err());
    assert!(resolve_trusted_ssh_keygen_in(&[fake_str.as_str()]).is_err());
    assert!(resolve_trusted_ssh_keygen_in(&["ssh-keygen"]).is_err());
    let link = tmp.join("ssh-keygen-link");
    std::os::unix::fs::symlink("/usr/bin/ssh-keygen", &link).expect("symlink");
    assert!(validate_trusted_system_binary(&link).is_err());
    // Positive: the allowlisted system binary resolves to an absolute path, never via PATH.
    if let Ok(p) = resolve_trusted_ssh_keygen_in(TRUSTED_SSH_KEYGEN_PATHS) {
        assert!(p.is_absolute());
        assert!(TRUSTED_SSH_KEYGEN_PATHS.contains(&p.to_string_lossy().as_ref()));
        let cmd = trusted_ssh_keygen_command().expect("trusted command");
        assert_eq!(Path::new(cmd.get_program()), p.as_path());
    }
    // Scratch dirs are exclusive 0700 CSPRNG-named directories.
    let d1 = create_private_sshsig_tmp_dir("cx_t_sshsig").expect("dir1");
    let d2 = create_private_sshsig_tmp_dir("cx_t_sshsig").expect("dir2");
    assert_ne!(d1, d2);
    let mode = fs::symlink_metadata(&d1).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    let _ = fs::remove_dir_all(&d1);
    let _ = fs::remove_dir_all(&d2);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn parses_rbac_scopes_and_approval_policies_and_fails_closed_on_malformed_toml() {
    let k_sec = [0x11u8; 32];
    let k_ui = [0x22u8; 32];
    let valid = format!(
        "version = \"1\"\n\
         quorum_two_way_door = 1\n\
         quorum_one_way_door = 2\n\n\
         [[maintainers]]\n\
         id = \"alice-sec\"\n\
         name = \"Alice\"\n\
         role = \"security\"\n\
         pubkey = \"{}\"\n\
         scopes = [\n\
           \"crates/auth/**\", # auth boundary\n\
           \"infra/**\",\n\
         ]\n\n\
         [[maintainers]]\n\
         id = \"bob-ui\"\n\
         name = \"Bob\"\n\
         role = \"frontend\"\n\
         pubkey = \"{}\"\n\
         scopes = [\"crates/ui/**\", \"docs/c#/**\"] # comment after array\n\n\
         [[approval_policies]]\n\
         name = \"auth-boundary\"\n\
         path_globs = [\"crates/auth/**\", \"infra/**\"]\n\
         risk_tags = [\n\
           \"security\",\n\
           \"one_way_door\",\n\
         ]\n\
         min_quorum = 2\n\
         required_roles = [\"security\"]\n\
         veto_roles = [\"security\", \"architect\"]\n",
        format_test_ring_pubkey(&k_sec),
        format_test_ring_pubkey(&k_ui),
    );
    let reg = MaintainersRegistry::from_toml_str(&valid).expect("parse RBAC toml");
    assert_eq!(reg.maintainers.len(), 2);
    assert_eq!(reg.maintainers[0].scopes, vec!["crates/auth/**", "infra/**"]);
    assert_eq!(reg.maintainers[1].scopes, vec!["crates/ui/**", "docs/c#/**"]);
    assert_eq!(reg.approval_policies.len(), 1);
    assert_eq!(reg.approval_policies[0].name, "auth-boundary");
    assert_eq!(reg.approval_policies[0].min_quorum, Some(2));
    assert_eq!(reg.approval_policies[0].required_roles, vec!["security"]);
    assert_eq!(reg.approval_policies[0].veto_roles, vec!["security", "architect"]);

    let base_m = format!(
        "[[maintainers]]\nid = \"alice\"\npubkey = \"{}\"\n",
        format_test_ring_pubkey(&k_sec)
    );
    // Unknown top-level `quorum` gives remediation hint.
    let err_q = MaintainersRegistry::from_toml_str(&format!("quorum = 2\n{base_m}"))
        .expect_err("must reject unknown top-level `quorum`");
    assert!(err_q.contains("quorum_two_way_door"), "{err_q}");

    // Fail-closed matrix: typo key, unknown table, unknown maintainer/policy keys, empty scopes,
    // blank item, `..` traversal, NUL byte, duplicate policy name, min_quorum = 0, >64 items/policies.
    let too_many_items = (0..=MAX_POLICY_LIST_ITEMS)
        .map(|i| format!("\"crates/m{i}/**\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut too_many_policies = base_m.clone();
    for i in 0..=MAX_APPROVAL_POLICIES {
        too_many_policies.push_str(&format!("[[approval_policies]]\nname = \"pol-{i}\"\n"));
    }

    for (label, bad) in [
        ("typo top-level", format!("quorun_one_way_door = 2\n{base_m}")),
        ("unknown table", format!("{base_m}[[policies]]\nname = \"x\"\n")),
        ("unknown maintainer key", format!("{base_m}extra = \"nope\"\n")),
        ("explicit empty scopes", format!("{base_m}scopes = []\n")),
        ("blank scope item", format!("{base_m}scopes = [\"  \"]\n")),
        ("traversal scope", format!("{base_m}scopes = [\"crates/../secret/**\"]\n")),
        ("nul in scope", format!("{base_m}scopes = [\"crates/a\0b/**\"]\n")),
        ("too many scopes", format!("{base_m}scopes = [{too_many_items}]\n")),
        (
            "unknown policy key",
            format!("{base_m}[[approval_policies]]\nname = \"p\"\nfoo = \"bar\"\n"),
        ),
        (
            "duplicate policy name",
            format!("{base_m}[[approval_policies]]\nname = \"dup\"\n[[approval_policies]]\nname = \"dup\"\n"),
        ),
        (
            "min_quorum = 0",
            format!("{base_m}[[approval_policies]]\nname = \"zero\"\nmin_quorum = 0\n"),
        ),
        (
            "traversal policy path_globs",
            format!("{base_m}[[approval_policies]]\nname = \"t\"\npath_globs = [\"../etc/**\"]\n"),
        ),
        (
            "blank risk_tag",
            format!("{base_m}[[approval_policies]]\nname = \"b\"\nrisk_tags = [\"\"]\n"),
        ),
        ("too many policies", too_many_policies),
    ] {
        assert!(
            MaintainersRegistry::from_toml_str(&bad).is_err(),
            "must reject {label}"
        );
    }
}

#[test]
fn globs_overlap_is_symmetric_and_scope_containment_is_asymmetric() {
    for (a, b, expected) in [
        ("crates/auth/**", "**", true),
        ("crates/auth/**", "crates/**", true),
        ("crates/auth/**", "crates/auth/jwt.rs", true),
        ("crates/auth/*.rs", "crates/*/jwt.rs", true),
        ("crates/auth/*.rs", "crates/auth/*.ts", false),
        ("crates/auth/**", "crates/ui/**", false),
        ("**/migrations/**", "services/pay/migrations/001.sql", true),
    ] {
        assert_eq!(globs_overlap(a, b), expected, "globs_overlap({a}, {b})");
        assert_eq!(globs_overlap(b, a), expected, "symmetry globs_overlap({b}, {a})");
    }

    let auth_scope = vec!["crates/auth/**".to_string()];
    let global_omitted: Vec<String> = Vec::new();
    let global_star = vec!["**".to_string()];

    assert!(maintainer_scope_covers_target(&auth_scope, &["crates/auth/jwt.rs".into()]));
    assert!(maintainer_scope_covers_target(&auth_scope, &["crates/auth/oauth/**".into()]));
    assert!(!maintainer_scope_covers_target(&auth_scope, &["crates/**".into()]));
    assert!(!maintainer_scope_covers_target(&auth_scope, &["**".into()]));
    assert!(!maintainer_scope_covers_target(&auth_scope, &[]));
    assert!(!maintainer_scope_covers_target(
        &auth_scope,
        &["crates/auth/jwt.rs".into(), "crates/ui/btn.tsx".into()],
    ));
    assert!(!maintainer_scope_covers_target(
        &global_omitted,
        &["crates/auth/../secrets.rs".into()],
    ));
    assert!(maintainer_scope_covers_target(&global_omitted, &[]));
    assert!(maintainer_scope_covers_target(&global_star, &["crates/auth/**".into()]));
}

#[test]
fn policy_evaluator_enforces_scopes_roles_veto_precedence_and_conditional_risk_tags_digest() {
    let stamp = blake3::hash(b"ADR-0004 body").to_hex().to_string();
    let base_meta = AdrSignedMetadata {
        title: "RBAC Policy",
        node_type: "DECISION",
        reversibility: "one_way_door",
        sensitivity: "public",
        path_globs: &[],
        risk_tags: &[],
        supersedes: &[],
    };
    let d_empty = adr_frontmatter_bound_digest(&stamp, &base_meta);
    let blank_tags = vec![" ".to_string(), "".to_string()];
    assert_eq!(
        adr_frontmatter_bound_digest(&stamp, &AdrSignedMetadata { risk_tags: &blank_tags, ..base_meta }),
        d_empty,
        "empty/whitespace risk_tags must preserve bit-for-bit v2 digest"
    );
    let sec_tags = vec!["security".to_string()];
    let d_sec = adr_frontmatter_bound_digest(
        &stamp,
        &AdrSignedMetadata { risk_tags: &sec_tags, ..base_meta },
    );
    assert_ne!(d_sec, d_empty);

    let k_sec = [0x11u8; 32];
    let k_arch = [0x22u8; 32];
    let k_ui = [0x33u8; 32];
    let k_rev = [0x44u8; 32];
    let toml = format!(
        "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
         [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{}\"\nscopes = [\"crates/auth/**\"]\n\
         [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{}\"\n\
         [[maintainers]]\nid = \"carol-ui\"\nrole = \"frontend\"\npubkey = \"{}\"\nscopes = [\"crates/ui/**\"]\n\
         [[maintainers]]\nid = \"dave-old\"\nrole = \"security\"\npubkey = \"{}\"\nrevoked_after = \"2025-01-01\"\n\
         [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nrisk_tags = [\"security\", \"one_way_door\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\", \"architect\"]\n",
        format_test_ring_pubkey(&k_sec),
        format_test_ring_pubkey(&k_arch),
        format_test_ring_pubkey(&k_ui),
        format_test_ring_pubkey(&k_rev),
    );
    let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse reg");
    let now = "2026-11-26T12:00:00Z";

    // 1. Auth-scoped OWD target: alice-sec (security, auth scope) + bob-arch (global) pass.
    let auth_paths = vec!["crates/auth/jwt.rs".to_string()];
    let auth_target = DecisionScopeTarget {
        path_globs: &auth_paths,
        risk_tags: &sec_tags,
        is_high_risk: true,
        is_constitutional: false,
    };
    let eff = reg.evaluate_effective_policy(&auth_target, 1, now);
    assert_eq!(eff.effective_min_quorum, 2);
    assert!(eff.required_roles.contains("security"));
    assert!(eff.eligible_maintainer_ids.contains("alice-sec"));
    assert!(eff.eligible_maintainer_ids.contains("bob-arch"));
    assert!(!eff.eligible_maintainer_ids.contains("carol-ui"));
    assert!(!eff.eligible_maintainer_ids.contains("dave-old"));

    // Carol (UI scope) cannot satisfy auth quorum; duplicate alice-sec cannot satisfy quorum 2.
    let v_dup = reg.evaluate_decision_signatures(
        &auth_target,
        1,
        now,
        &["alice-sec".into(), "alice-sec".into(), "carol-ui".into()],
        &[],
    );
    assert!(!v_dup.is_approved());

    // Alice + Bob satisfy quorum 2 + required security role!
    let v_ok = reg.evaluate_decision_signatures(
        &auth_target,
        1,
        now,
        &["alice-sec".into(), "bob-arch".into()],
        &[],
    );
    assert!(v_ok.is_approved());

    // Monotonic policy.lock.json floor = 3 overrides policy min_quorum = 2 -> unsatisfiable!
    let v_floor = reg.evaluate_decision_signatures(
        &auth_target,
        3,
        now,
        &["alice-sec".into(), "bob-arch".into()],
        &[],
    );
    assert!(!v_floor.is_approved());
    assert!(v_floor.reason().unwrap_or("").contains("UNSATISFIABLE_QUORUM"));

    // Deny-overrides-allow: Bob (architect in veto_roles) vetoing overrides 2 approvals!
    let v_veto = reg.evaluate_decision_signatures(
        &auth_target,
        1,
        now,
        &["alice-sec".into(), "bob-arch".into()],
        &["bob-arch".into()],
    );
    assert!(v_veto.is_vetoed());

    // Anti-bypass: unscoped target (empty path_globs) matches auth-gate policy AND excludes
    // scoped alice-sec -> missing global security role -> fails closed!
    let unscoped_target = DecisionScopeTarget {
        path_globs: &[],
        risk_tags: &sec_tags,
        is_high_risk: true,
        is_constitutional: false,
    };
    let eff_unscoped = reg.evaluate_effective_policy(&unscoped_target, 1, now);
    assert!(eff_unscoped.matched_policy_names.contains(&"auth-gate".to_string()));
    assert!(!eff_unscoped.eligible_maintainer_ids.contains("alice-sec"));
    assert!(eff_unscoped.unsatisfiable_reason.as_deref().unwrap_or("").contains("UNSATISFIABLE_QUORUM"));

    // Full signature audit: approve + co-sign passes, veto overrides, >64 sigs fails closed.
    let sig_a = sign_adr_test_ring("alice-sec", &k_sec, "ADR-400", &d_sec);
    let sig_b = sign_adr_test_ring("bob-arch", &k_arch, "ADR-400", &d_sec);
    let veto_b = sign_adr_veto_test_ring("bob-arch", &k_arch, "ADR-400", &d_sec);
    let audit_ok = verify_adr_signatures_against_policy(
        &reg,
        "ADR-400",
        &d_sec,
        Some(&sig_a),
        Some("alice-sec"),
        &[AdrSignatureEntry {
            signer: "bob-arch".into(),
            sig: sig_b.clone(),
            decision: SignatureDecision::Approve,
            signed_at: None,
            reason: None,
        }],
        &auth_target,
        1,
        now,
    );
    assert!(audit_ok.verdict.is_approved(), "{audit_ok:?}");

    let audit_veto = verify_adr_signatures_against_policy(
        &reg,
        "ADR-400",
        &d_sec,
        Some(&sig_a),
        Some("alice-sec"),
        &[
            AdrSignatureEntry {
                signer: "bob-arch".into(),
                sig: sig_b,
                decision: SignatureDecision::Approve,
                signed_at: None,
                reason: None,
            },
            AdrSignatureEntry {
                signer: "bob-arch".into(),
                sig: veto_b,
                decision: SignatureDecision::Veto,
                signed_at: None,
                reason: Some("Missing threat model".into()),
            },
        ],
        &auth_target,
        1,
        now,
    );
    assert!(audit_veto.verdict.is_vetoed(), "{audit_veto:?}");

    // Exceeding MAX_ADR_SIGNATURES fails closed immediately.
    let spam: Vec<AdrSignatureEntry> = (0..=MAX_ADR_SIGNATURES)
        .map(|i| AdrSignatureEntry {
            signer: format!("spam-{i}"),
            sig: "fake".into(),
            decision: SignatureDecision::Approve,
            signed_at: None,
            reason: None,
        })
        .collect();
    let audit_spam = verify_adr_signatures_against_policy(
        &reg,
        "ADR-400",
        &d_sec,
        None,
        None,
        &spam,
        &auth_target,
        1,
        now,
    );
    assert!(!audit_spam.verdict.is_approved());
    assert_eq!(audit_spam.truncated_excess_signatures, 1);
}

#[test]
fn domain_separated_ed25519_veto_and_hitl_reject_signatures_cannot_cross_replay() {
    let tmp = std::env::temp_dir().join(format!("cx_maint_veto_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir");
    let (priv_path, pub_key) = gen_ephemeral_ed25519(&tmp, "sec_ed25519");
    let toml = format!("[[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{pub_key}\"\n");
    let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse");

    let digest = blake3::hash(b"ADR-0004 real ed25519 test").to_hex().to_string();
    let now = "2026-11-26T12:00:00Z";

    let approve_sig = sign_adr_ssh_keygen(&priv_path, "ADR-0004", &digest).expect("sign approve");
    let veto_sig = sign_adr_veto_sshsig(&priv_path, "ADR-0004", &digest).expect("sign veto");
    let reject_sig =
        sign_hitl_reject_sshsig(&priv_path, "MUT-9", "ADR-0004", &digest, "alice-sec")
            .expect("sign hitl reject");

    assert_eq!(
        verify_adr_signature(&reg, "ADR-0004", &digest, &approve_sig, Some("alice-sec"), now),
        Some("alice-sec".to_string())
    );
    assert_eq!(
        verify_adr_veto_sshsig(&reg, "ADR-0004", &digest, &veto_sig, Some("alice-sec"), now),
        Some("alice-sec".to_string())
    );
    assert_eq!(
        verify_hitl_reject_sshsig(&reg, "MUT-9", "ADR-0004", &digest, "alice-sec", &reject_sig, now),
        Some("alice-sec".to_string())
    );

    // Strict domain separation: approve CANNOT replay as veto, veto CANNOT replay as approve,
    // and HITL reject fails if mutation_id/uid/digest/reviewer changes.
    assert_eq!(
        verify_adr_veto_sshsig(&reg, "ADR-0004", &digest, &approve_sig, Some("alice-sec"), now),
        None
    );
    assert_eq!(
        verify_adr_signature(&reg, "ADR-0004", &digest, &veto_sig, Some("alice-sec"), now),
        None
    );
    assert_eq!(
        verify_hitl_reject_sshsig(&reg, "MUT-OTHER", "ADR-0004", &digest, "alice-sec", &reject_sig, now),
        None
    );

    let _ = fs::remove_dir_all(&tmp);
}
