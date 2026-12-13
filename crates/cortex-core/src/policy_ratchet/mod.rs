//! Hierarchical Policy Inheritance ("Strictness Ratchet"), `policy.lock.json` (`O_NOFOLLOW` + `BLAKE3`,
//! `schema_version = "1.3"`), Ready-Made Governance Templates (`Strict`, `Balanced`, `Startup`),
//! and `~/.cortex/profile.yaml` Personal ZPD Overlay (`ADR-0003`, `ADR-0011`, `ADR-0020`, `ADR-0021`).

#![forbid(unsafe_code)]

mod controls;
mod io;
mod lockfile;
pub mod presets;
mod profile;

pub use controls::{
    ExternalHostPolicy, GitLocalWritePolicy, MAX_POLICY_CONTROLS_BYTES, PolicyControls,
    PolicyTemplateKind, check_egress_allowed, check_required_axioms, check_rule_severities,
    effective_quorum_floor, egress_strictness_rank, egress_strictness_rank_exact,
    merge_policy_ratchet, rule_severity_rank, validate_policy_controls_paths,
};
pub use io::verify_workspace_target_no_symlink_chain;
pub use lockfile::{
    MAX_POLICY_LOCK_BYTES, POLICY_LOCK_FILENAME, POLICY_LOCK_LEGACY_SCHEMA_VERSION,
    POLICY_LOCK_SCHEMA_VERSION, POLICY_LOCK_V1_1_SCHEMA_VERSION, POLICY_LOCK_V1_2_SCHEMA_VERSION,
    PolicyLockfile, UpgradePolicyLockState, compute_policy_lock,
    compute_policy_lock_with_parent_floor, find_ancestor_policy_lock_nofollow,
    load_verified_repo_path_policy_fast, policy_lock_egress_strictly_local,
    resolve_policy_lock_union_egress_strictly_local, verify_legacy_v1_policy_lock_for_upgrade,
    verify_policy_lock_canonical_fast, verify_policy_lock_for_upgrade,
    verify_policy_lock_nofollow, verify_policy_lock_str_canonical,
    write_policy_lock_nofollow,
};
pub use presets::{
    ConstitutionPreset, build_constitution_from_template_and_preset,
    policy_controls_from_template_and_preset,
};
pub use profile::{
    MAX_PERSONAL_PROFILE_BYTES, PersonalExpertiseOverlay, PersonalProfile,
    build_constitution_from_template, merge_personal_profile_into_constitution,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_ratchet::io::snapshot_workspace_policy_digests;
    use crate::policy_ratchet::lockfile::{
        compute_canonical_lock_blake3_v1, compute_canonical_lock_blake3_v1_3,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;

    #[test]
    fn personal_profile_rejects_uid_mismatch_and_accepts_owner_uid() {
        let dir = std::env::temp_dir().join(format!("cx-profile-uid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let profile_path = dir.join("profile.yaml");
        fs::write(
            &profile_path,
            "version: \"3.3\"\nidentity:\n  profile: \"Staff Engineer\"\n  primary_language: \"en\"\n  preserve_english_terms: true\n",
        )
        .unwrap();

        let err = PersonalProfile::load_from_path_nofollow_for_uid(&profile_path, u32::MAX)
            .expect_err("UID mismatch must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("UID mismatch"));

        let loaded = PersonalProfile::load_from_path_nofollow(&profile_path)
            .expect("owner UID load succeeds")
            .expect("profile present");
        assert_eq!(
            loaded.identity.as_ref().map(|i| i.profile.as_str()),
            Some("Staff Engineer")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_lock_parse_validates_maintainers_toml_fail_closed() {
        let dir = std::env::temp_dir().join(format!("cx-lock-maint-val-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("_genesis")).unwrap();

        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);

        // Unknown top-level key (`quorum = 2`) MUST fail closed before sealing!
        fs::write(
            dir.join("_genesis/maintainers.toml"),
            "quorum = 2\n[[maintainers]]\nid = \"alice\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"\n",
        )
        .unwrap();
        let err_unknown = compute_policy_lock(&dir, &controls, &[])
            .expect_err("malformed maintainers.toml must fail closed during compute_policy_lock");
        assert!(
            err_unknown.contains("POLICY_TAMPER_DETECTED")
                && err_unknown.contains("quorum_two_way_door"),
            "{err_unknown}"
        );

        // Valid RBAC maintainers.toml seals cleanly and verifies cleanly.
        let valid_toml = "\
version = \"1\"
quorum_two_way_door = 1
quorum_one_way_door = 2

[[maintainers]]
id = \"alice-sec\"
name = \"Alice\"
role = \"security\"
pubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"
scopes = [\"crates/auth/**\", \"infra/**\"]

[[approval_policies]]
name = \"auth-boundary\"
path_globs = [\"crates/auth/**\"]
risk_tags = [\"security\", \"one_way_door\"]
min_quorum = 2
required_roles = [\"security\"]
veto_roles = [\"security\", \"architect\"]
";
        fs::write(dir.join("_genesis/maintainers.toml"), valid_toml).unwrap();
        let lock = compute_policy_lock(&dir, &controls, &[]).expect("valid RBAC toml seals");
        assert_eq!(lock.schema_version, POLICY_LOCK_SCHEMA_VERSION);
        write_policy_lock_nofollow(&dir, &lock).unwrap();
        assert!(verify_policy_lock_nofollow(&dir).expect("verify intact").is_some());

        // Forged BLAKE3 lock over a malformed maintainers.toml MUST reject on parse validation!
        let bad_toml = "[[maintainers]]\nid = \"alice\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"\nscopes = []\n";
        fs::write(dir.join("_genesis/maintainers.toml"), bad_toml).unwrap();
        let bad_hash = blake3::hash(bad_toml.as_bytes()).to_hex().to_string();
        let mut forged_lock = lock.clone();
        forged_lock.maintainers_blake3 = Some(bad_hash);
        forged_lock.lock_blake3 = compute_canonical_lock_blake3_v1_3(
            &forged_lock.schema_version,
            &forged_lock.effective_controls,
            &forged_lock.hierarchy,
            &forged_lock.constitution_blake3,
            &forged_lock.rules_blake3,
            &forged_lock.maintainers_blake3,
            &forged_lock.packs_blake3,
            &forged_lock.parent_controls_floor,
        );
        write_policy_lock_nofollow(&dir, &forged_lock).unwrap();
        let err_verify = verify_policy_lock_nofollow(&dir)
            .expect_err("verify_policy_lock_nofollow must parse-validate maintainers.toml");
        assert!(
            err_verify.contains("POLICY_TAMPER_DETECTED") && err_verify.contains("scopes = []"),
            "{err_verify}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h10_verify_policy_lock_for_upgrade_distinguishes_v1_v1_1_v1_2_and_tamper() {
        let dir = std::env::temp_dir().join(format!("cx-h10-upgrade-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("_genesis")).unwrap();
        fs::create_dir_all(dir.join(".cortex/rules")).unwrap();
        fs::write(dir.join("_genesis/constitution.yaml"), "version: \"3.3\"\nproject_id: \"h10\"\n")
            .unwrap();
        fs::write(dir.join(".cortex/rules/r1.yaml"), "id: r1\n").unwrap();

        assert!(verify_policy_lock_for_upgrade(&dir).expect("absent lock").is_none());

        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let mut v1_controls = controls.clone();
        v1_controls.external_host_policy = None;
        v1_controls.git_local_write_policy = None;
        let digests = snapshot_workspace_policy_digests(&dir).expect("digests");
        let v1_hash = compute_canonical_lock_blake3_v1(
            "1.0",
            &v1_controls,
            &[],
            &digests.constitution_blake3,
            &digests.rules_blake3,
        );
        let v1_lock = PolicyLockfile {
            schema_version: "1.0".to_string(),
            effective_controls: v1_controls,
            hierarchy: Vec::new(),
            constitution_blake3: digests.constitution_blake3.clone(),
            rules_blake3: digests.rules_blake3.clone(),
            maintainers_blake3: None,
            packs_blake3: BTreeMap::new(),
            parent_controls_floor: None,
            lock_blake3: v1_hash,
        };
        write_policy_lock_nofollow(&dir, &v1_lock).unwrap();

        let state_v1 = verify_policy_lock_for_upgrade(&dir)
            .expect("v1 lock verifies for upgrade")
            .expect("some lock");
        assert!(state_v1.is_legacy_v1());
        assert!(!state_v1.is_v1_2());
        assert!(!state_v1.is_v1_3());
        assert!(matches!(state_v1, UpgradePolicyLockState::LegacyV1(_)));
        assert!(verify_legacy_v1_policy_lock_for_upgrade(&dir).expect("compat v1").is_some());

        fs::write(
            dir.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\nproject_id: \"tampered\"\n",
        )
        .unwrap();
        let err_v1_tamper = verify_policy_lock_for_upgrade(&dir)
            .expect_err("tampered v1 lock must fail closed");
        assert!(err_v1_tamper.contains("POLICY_TAMPER_DETECTED"), "{err_v1_tamper}");

        let v1_3_lock = compute_policy_lock(&dir, &controls, &[]).expect("compute v1.3");
        assert_eq!(v1_3_lock.schema_version, POLICY_LOCK_SCHEMA_VERSION);
        write_policy_lock_nofollow(&dir, &v1_3_lock).unwrap();
        let state_v1_3 = verify_policy_lock_for_upgrade(&dir)
            .expect("v1.3 lock verifies for upgrade")
            .expect("some lock");
        assert!(!state_v1_3.is_legacy_v1());
        assert!(state_v1_3.is_v1_2());
        assert!(state_v1_3.is_v1_3());
        assert!(matches!(state_v1_3, UpgradePolicyLockState::CurrentV1_1(_)));
        assert!(verify_legacy_v1_policy_lock_for_upgrade(&dir).expect("compat v1.3").is_none());

        fs::write(dir.join(".cortex/rules/r1.yaml"), "id: tampered\n").unwrap();
        let err_v1_3_tamper = verify_policy_lock_for_upgrade(&dir)
            .expect_err("tampered v1.3 lock must fail closed");
        assert!(err_v1_3_tamper.contains("POLICY_TAMPER_DETECTED"), "{err_v1_3_tamper}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn l5_verify_no_symlink_chain_walks_every_component_from_root_to_target() {
        let base = std::env::temp_dir().join(format!("cx-l5-symchain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_ws = base.join("real_ws");
        fs::create_dir_all(real_ws.join("_genesis")).unwrap();
        fs::create_dir_all(real_ws.join(".cortex/rules")).unwrap();
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("evil.yaml"), "id: evil\n").unwrap();

        let sym_gp = base.join("sym_gp");
        std::os::unix::fs::symlink(&real_ws, &sym_gp).unwrap();
        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let err_gp = compute_policy_lock(&sym_gp, &controls, &[])
            .expect_err("symlinked workspace grandparent must fail closed");
        assert!(err_gp.contains("POLICY_TAMPER_DETECTED"), "{err_gp}");

        let sym_sub = real_ws.join(".cortex/rules/nested_link");
        std::os::unix::fs::symlink(&outside, &sym_sub).unwrap();
        let err_sub = compute_policy_lock(&real_ws, &controls, &[])
            .expect_err("symlinked subdir inside .cortex/rules must fail closed");
        assert!(err_sub.contains("POLICY_TAMPER_DETECTED"), "{err_sub}");

        let err_dotdot = verify_workspace_target_no_symlink_chain(
            &real_ws,
            &real_ws.join("_genesis/../outside/evil.yaml"),
        )
        .expect_err("parent traversal must fail closed");
        assert!(err_dotdot.contains("POLICY_TAMPER_DETECTED"), "{err_dotdot}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn adr0025_policy_lock_hashes_nested_packs_recursively_and_rejects_nested_symlinks() {
        let base = std::env::temp_dir().join(format!("cx-adr25-packs-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let outside = base.join("outside");
        fs::create_dir_all(ws.join(".cortex-pack/nested")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(ws.join(".cortex-pack/top.pack"), "{\"pack_id\":\"top\"}\n").unwrap();
        fs::write(
            ws.join(".cortex-pack/nested/sub.pack"),
            "{\"pack_id\":\"sub\"}\n",
        )
        .unwrap();
        fs::write(outside.join("decoy.txt"), "decoy").unwrap();

        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let lock = compute_policy_lock(&ws, &controls, &[]).expect("compute lock with nested pack");
        assert!(lock.packs_blake3.contains_key("top.pack"));
        assert!(lock.packs_blake3.contains_key("nested/sub.pack"));
        write_policy_lock_nofollow(&ws, &lock).unwrap();
        assert!(
            verify_policy_lock_nofollow(&ws)
                .expect("verify ok")
                .is_some()
        );

        // Tampering the nested pack invalidates policy.lock.json!
        fs::write(
            ws.join(".cortex-pack/nested/sub.pack"),
            "{\"pack_id\":\"tampered\"}\n",
        )
        .unwrap();
        assert!(verify_policy_lock_nofollow(&ws).is_err());

        // Restoring and planting a nested non-`.pack` symlink fails closed!
        fs::write(
            ws.join(".cortex-pack/nested/sub.pack"),
            "{\"pack_id\":\"sub\"}\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            outside.join("decoy.txt"),
            ws.join(".cortex-pack/nested/decoy.txt"),
        )
        .unwrap();
        let sym_err = verify_policy_lock_nofollow(&ws)
            .expect_err("nested non-.pack symlink must fail closed");
        assert!(sym_err.contains("POLICY_TAMPER_DETECTED"), "{sym_err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn adr0026_policy_lock_egress_union_checks_effective_and_parent_floor_without_short_circuit() {
        let make_lock = |effective_mode: &str, floor_mode: Option<&str>| {
            let mut effective = PolicyControls::from_template(PolicyTemplateKind::Balanced);
            effective.egress_mode = effective_mode.to_string();
            let floor = floor_mode.map(|mode| {
                let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
                controls.egress_mode = mode.to_string();
                controls
            });
            PolicyLockfile {
                schema_version: POLICY_LOCK_SCHEMA_VERSION.to_string(),
                effective_controls: effective,
                hierarchy: Vec::new(),
                constitution_blake3: None,
                rules_blake3: BTreeMap::new(),
                maintainers_blake3: None,
                packs_blake3: BTreeMap::new(),
                parent_controls_floor: floor,
                lock_blake3: String::new(),
            }
        };

        let cloud = make_lock("cloud_llm", None);
        let strict = make_lock("strictly_local", None);
        let floor_strict = make_lock("cloud_llm", Some("strictly_local"));
        let bad_floor = make_lock("strictly_local", Some(" STRICTLY_LOCAL "));
        let bad_effective = make_lock(" cloud_llm\n", None);

        assert_eq!(
            resolve_policy_lock_union_egress_strictly_local(None, None),
            Ok(false)
        );
        assert_eq!(
            resolve_policy_lock_union_egress_strictly_local(Some(&cloud), Some(&cloud)),
            Ok(false)
        );
        assert_eq!(
            resolve_policy_lock_union_egress_strictly_local(Some(&strict), None),
            Ok(true)
        );
        assert_eq!(
            resolve_policy_lock_union_egress_strictly_local(Some(&cloud), Some(&strict)),
            Ok(true)
        );
        assert_eq!(
            resolve_policy_lock_union_egress_strictly_local(Some(&floor_strict), Some(&cloud)),
            Ok(true)
        );
        assert_eq!(
            resolve_policy_lock_union_egress_strictly_local(Some(&cloud), Some(&floor_strict)),
            Ok(true)
        );

        let err_floor = resolve_policy_lock_union_egress_strictly_local(Some(&bad_floor), None)
            .expect_err("malformed parent_controls_floor.egress_mode must fail closed");
        assert!(err_floor.contains("POLICY_TAMPER_DETECTED"), "{err_floor}");

        let err_union =
            resolve_policy_lock_union_egress_strictly_local(Some(&strict), Some(&bad_effective))
                .expect_err("malformed caller egress_mode must not be masked by strict base");
        assert!(err_union.contains("POLICY_TAMPER_DETECTED"), "{err_union}");
    }
}
