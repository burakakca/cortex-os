//! Unit tests for stateless offline XML fallback, quorum/veto checks, and monotonic grant visibility.

#![forbid(unsafe_code)]

use super::*;
use crate::adr::{stamp_markdown_document_with_sig, veto_markdown_document};
use cortex_core::{
    PolicyControls, PolicyTemplateKind, adr_frontmatter_signing_digest, compute_policy_lock,
    parse_markdown_adr, write_policy_lock_nofollow,
};
use std::path::PathBuf;
use std::process::Command;

fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let kp = dir.join(format!("{name}_ed25519"));
    let _ = fs::remove_file(&kp);
    let _ = fs::remove_file(kp.with_extension("pub"));
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("ssh-keygen")
            .success()
    );
    let pubkey = fs::read_to_string(kp.with_extension("pub"))
        .expect("read pub")
        .trim()
        .to_string();
    (kp, pubkey)
}

#[test]
fn stateless_fallback_enforces_quorum_policy_lock_required_role_and_veto() {
    let tmp = std::env::temp_dir().join(format!("cx-stateless-p2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();

    let (alice_k, alice_pub) = gen_key(&tmp, "alice");
    let (bob_k, bob_pub) = gen_key(&tmp, "bob");
    let (dev_k, dev_pub) = gen_key(&tmp, "dev");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "\
quorum_two_way_door = 1
quorum_one_way_door = 1

[[maintainers]]
id = \"alice-sec\"
role = \"security\"
pubkey = \"{alice_pub}\"

[[maintainers]]
id = \"bob-arch\"
role = \"architect\"
pubkey = \"{bob_pub}\"

[[maintainers]]
id = \"dev-ui\"
role = \"frontend\"
pubkey = \"{dev_pub}\"

[[approval_policies]]
name = \"auth-sec\"
path_globs = [\"crates/auth/**\"]
required_roles = [\"security\"]
veto_roles = [\"architect\"]
"
        ),
    )
    .unwrap();
    // `policy.lock.json` enforces quorum_one_way_door = 2 even though maintainers.toml says 1!
    let lock = compute_policy_lock(
        &ws,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &[],
    )
    .expect("compute lock");
    write_policy_lock_nofollow(&ws, &lock).unwrap();

    let raw = "---\nuid: ADR-OFF-1\ntitle: Auth Token Binding\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nBind session tokens to device context.\n";
    // 1-sig by alice-sec -> rejected by policy.lock.json floor = 2!
    let (one_sig, _, _) = stamp_markdown_document_with_sig(
        raw,
        "docs/adr/ADR-OFF-1.md",
        "2026-11-26T10:00:00Z",
        Some("alice-sec"),
        Some(&alice_k),
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-OFF-1.md"), &one_sig).unwrap();
    assert!(
        build_stateless_offline_xml_fallback(&ws, "auth session tokens").is_none(),
        "1-sig ADR must be rejected when policy.lock.json requires quorum 2"
    );

    // 2-sig by bob-arch + dev-ui (missing required `security` role!) -> rejected!
    let (no_sec_1, _, _) = stamp_markdown_document_with_sig(
        raw,
        "docs/adr/ADR-OFF-1.md",
        "2026-11-26T10:00:00Z",
        Some("bob-arch"),
        Some(&bob_k),
    )
    .unwrap();
    let (no_sec_2, _, _) = stamp_markdown_document_with_sig(
        &no_sec_1,
        "docs/adr/ADR-OFF-1.md",
        "2026-11-26T10:01:00Z",
        Some("dev-ui"),
        Some(&dev_k),
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-OFF-1.md"), &no_sec_2).unwrap();
    assert!(
        build_stateless_offline_xml_fallback(&ws, "auth session tokens").is_none(),
        "ADR missing required `security` role must be rejected"
    );

    // 2-sig by alice-sec + bob-arch -> ACCEPTED!
    let (ok_2, _, _) = stamp_markdown_document_with_sig(
        &one_sig,
        "docs/adr/ADR-OFF-1.md",
        "2026-11-26T10:02:00Z",
        Some("bob-arch"),
        Some(&bob_k),
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-OFF-1.md"), &ok_2).unwrap();
    let xml = build_stateless_offline_xml_fallback(&ws, "auth session tokens")
        .expect("2-sig ADR with security role must pass");
    assert!(xml.contains("ADR-OFF-1"));

    // Omitting `sensitivity:` MUST default to `local_only` and be excluded fail-closed!
    let nosens_body = "Omitted sensitivity must fail closed as local_only.";
    let nosens_hash = blake3::hash(nosens_body.as_bytes()).to_hex().to_string();
    let nosens_draft = format!(
        "---\nuid: ADR-OFF-NOSENS\ntitle: Secret Default\nreversibility: two_way_door\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {nosens_hash}\n---\n\n{nosens_body}\n"
    );
    let parsed_nosens = parse_markdown_adr(&nosens_draft).unwrap();
    assert!(parsed_nosens.frontmatter.sensitivity.is_none());
    let bound_nosens = adr_frontmatter_signing_digest(&parsed_nosens.frontmatter, &nosens_hash);
    let sig_a =
        cortex_core::sign_adr_ssh_keygen(&alice_k, "ADR-OFF-NOSENS", &bound_nosens).unwrap();
    let sig_b = cortex_core::sign_adr_ssh_keygen(&bob_k, "ADR-OFF-NOSENS", &bound_nosens).unwrap();
    let nosens_signed = format!(
        "---\nuid: ADR-OFF-NOSENS\ntitle: Secret Default\nreversibility: two_way_door\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {nosens_hash}\ncortex_sigs:\n  - signer: alice-sec\n    sig: |\n      {}\n  - signer: bob-arch\n    sig: |\n      {}\n---\n\n{nosens_body}\n",
        sig_a.replace('\n', "\n      "),
        sig_b.replace('\n', "\n      "),
    );
    fs::write(ws.join("docs/adr/ADR-OFF-NOSENS.md"), &nosens_signed).unwrap();
    assert!(
        build_stateless_offline_xml_fallback(&ws, "Secret Default").is_none(),
        "ADR omitting sensitivity must default to LocalOnly and OOD ADR-OFF-1 must abstain"
    );
    let xml_no_sens = build_stateless_offline_xml_fallback(&ws, "Secret Default auth session tokens")
        .expect("xml still returns ADR-OFF-1");
    assert!(xml_no_sens.contains("ADR-OFF-1"));
    assert!(
        !xml_no_sens.contains("ADR-OFF-NOSENS"),
        "ADR omitting sensitivity must default to LocalOnly and be excluded"
    );
    let _ = fs::remove_file(ws.join("docs/adr/ADR-OFF-NOSENS.md"));

    // Veto by bob-arch -> REJECTED!
    let (vetoed, _, _, _) = veto_markdown_document(
        &ok_2,
        "docs/adr/ADR-OFF-1.md",
        "2026-11-26T10:03:00Z",
        "bob-arch",
        &bob_k,
        Some("Blocked"),
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-OFF-1.md"), &vetoed).unwrap();
    assert!(
        build_stateless_offline_xml_fallback(&ws, "auth session tokens").is_none(),
        "vetoed ADR must be rejected from offline recall"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn h12_stateless_fallback_emits_loud_tamper_alert_with_zero_workspace_injection() {
    let tmp = std::env::temp_dir().join(format!("cx-stateless-h12-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let ws = tmp.join("ws");
    fs::create_dir_all(&ws).unwrap();

    let mut c = cortex_core::build_constitution_from_template(
        PolicyTemplateKind::Balanced,
        Some("h12"),
    );
    c.axioms[0].statement = "UNIQUE_AXIOM_SHOULD_NOT_INJECT_ON_TAMPER".to_string();
    c.write_to_workspace_nofollow(&ws).unwrap();

    let lock = compute_policy_lock(
        &ws,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &[],
    )
    .expect("compute lock");
    write_policy_lock_nofollow(&ws, &lock).unwrap();

    // Tamper `_genesis/constitution.yaml` after lock so `verify_policy_lock_nofollow` fails!
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        format!("{}\n# tampered\n", c.to_yaml_string()),
    )
    .unwrap();

    let xml =
        build_stateless_offline_xml_fallback(&ws, "UNIQUE_AXIOM_SHOULD_NOT_INJECT_ON_TAMPER")
            .expect("must emit loud tamper warning envelope");
    assert!(
        xml.contains(STATELESS_POLICY_TAMPER_BANNER),
        "expected tamper banner: {xml}"
    );
    assert!(xml.contains("POLICY_TAMPER_DETECTED"), "{xml}");
    assert!(
        !xml.contains("UNIQUE_AXIOM_SHOULD_NOT_INJECT_ON_TAMPER"),
        "must inject ZERO workspace axioms on tamper: {xml}"
    );

    let deduped = build_stateless_offline_xml_fallback_deduped_with_epoch(
        &ws,
        "UNIQUE_AXIOM_SHOULD_NOT_INJECT_ON_TAMPER",
        Some("h12-session"),
        None,
    );
    match deduped {
        StatelessFallbackOutcome::Emit(out) => {
            assert!(out.contains(STATELESS_POLICY_TAMPER_BANNER), "{out}");
            assert!(!out.contains("UNIQUE_AXIOM_SHOULD_NOT_INJECT_ON_TAMPER"));
        }
        other => panic!("expected Emit(tamper alert), got {other:?}"),
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn session_bootstrap_stateless_fallback_enforces_tamper_strictly_local_and_epoch_dedup() {
    let tmp = std::env::temp_dir().join(format!("cx-stateless-bootstrap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let ws = tmp.join("ws");
    fs::create_dir_all(&ws).unwrap();

    let mut c = cortex_core::build_constitution_from_template(
        PolicyTemplateKind::Balanced,
        Some("bootstrap-offline"),
    );
    c.axioms[0].statement = "BOOTSTRAP_CONSTITUTIONAL_INVARIANT_MARKER".to_string();
    c.write_to_workspace_nofollow(&ws).unwrap();

    let balanced_lock = compute_policy_lock(
        &ws,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &[],
    )
    .expect("balanced lock");
    write_policy_lock_nofollow(&ws, &balanced_lock).unwrap();

    // 1. First session-bootstrap turn emits axioms cleanly even with empty query.
    match build_stateless_offline_xml_bootstrap_deduped(&ws, Some("boot-offline-s1"), None) {
        StatelessFallbackOutcome::Emit(xml) => {
            assert!(xml.contains("BOOTSTRAP_CONSTITUTIONAL_INVARIANT_MARKER"), "{xml}");
        }
        other => panic!("expected Emit on first bootstrap turn, got {other:?}"),
    }

    // 2. Repeated bootstrap in the same session suppresses unchanged payload.
    assert_eq!(
        build_stateless_offline_xml_bootstrap_deduped(&ws, Some("boot-offline-s1"), None),
        StatelessFallbackOutcome::AlreadyEmittedForSession
    );

    // 3. Advancing compaction epoch re-emits the bootstrap snapshot.
    match build_stateless_offline_xml_bootstrap_deduped(
        &ws,
        Some("boot-offline-s1"),
        Some("epoch-2"),
    ) {
        StatelessFallbackOutcome::Emit(xml) => {
            assert!(xml.contains("BOOTSTRAP_CONSTITUTIONAL_INVARIANT_MARKER"), "{xml}");
        }
        other => panic!("expected Emit after compaction epoch reset, got {other:?}"),
    }

    // 4. `strictly_local` lock without a verified local endpoint emits ONLY the suppression
    //    policy notice with ZERO workspace axiom injection.
    let mut strict_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    strict_controls.egress_mode = "strictly_local".to_string();
    let strict_lock = compute_policy_lock(&ws, &strict_controls, &[]).expect("strict lock");
    write_policy_lock_nofollow(&ws, &strict_lock).unwrap();
    match build_stateless_offline_xml_bootstrap_deduped(&ws, Some("boot-offline-s2"), None) {
        StatelessFallbackOutcome::Emit(xml) => {
            assert!(xml.contains("mode=\"strictly_local\""), "{xml}");
            assert!(xml.contains("egress=\"suppressed\""), "{xml}");
            assert!(!xml.contains("BOOTSTRAP_CONSTITUTIONAL_INVARIANT_MARKER"), "{xml}");
        }
        other => panic!("expected Emit(strictly_local suppression notice), got {other:?}"),
    }

    // 5. Tampering `_genesis/constitution.yaml` against `policy.lock.json` emits tamper alert
    //    with ZERO workspace axiom injection.
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        format!("{}\n# tampered\n", c.to_yaml_string()),
    )
    .unwrap();
    match build_stateless_offline_xml_bootstrap_deduped(&ws, Some("boot-offline-s3"), None) {
        StatelessFallbackOutcome::Emit(xml) => {
            assert!(xml.contains(STATELESS_POLICY_TAMPER_BANNER), "{xml}");
            assert!(xml.contains("POLICY_TAMPER_DETECTED"), "{xml}");
            assert!(!xml.contains("BOOTSTRAP_CONSTITUTIONAL_INVARIANT_MARKER"));
        }
        other => panic!("expected Emit(tamper alert), got {other:?}"),
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn offline_recall_grants_visibility_is_strictly_monotonic_and_blocks_orphan_spoofing() {
    // 1. UnverifiedOrphan MUST stay None even when client passes a forged `_meta.origin_trace_id`!
    let (vis_orphan_spoof, trace_orphan_spoof) =
        resolve_offline_recall_grants_visibility_for_caller(
            GrantCallerIdentity::UnverifiedOrphan {
                reason: "pid1_untrusted".to_string(),
            },
            Some("forged-sub"),
        );
    assert_eq!(vis_orphan_spoof, RecallGrantsVisibility::None);
    assert_eq!(
        trace_orphan_spoof.as_deref(),
        Some("__unverified_ancestry__:pid1_untrusted")
    );

    // 2. VerifiedHumanParent / ReauthenticatedOrphanParent downgrade monotonically on client trace,
    //    keep reauthenticated orphans in disjoint `__reauth__:` / `__reauth_sub__:` dedup scopes,
    //    and fail closed to None on reserved internal prefixes (`__reauth__:`, `__reauth_sub__:`,
    //    `__unverified_ancestry__:`).
    let human_parent = GrantCallerIdentity::VerifiedHumanParent;
    let reauth_parent = GrantCallerIdentity::ReauthenticatedOrphanParent {
        attestation_id: "REAUTH-01".to_string(),
        workspace_ns: "ws:test0000000000000000000000000000".to_string(),
    };
    assert_eq!(
        resolve_offline_recall_grants_visibility_for_caller(human_parent.clone(), None),
        (RecallGrantsVisibility::AllWorkspaceGrants, None)
    );
    assert_eq!(
        resolve_offline_recall_grants_visibility_for_caller(
            human_parent.clone(),
            Some("sub-legit")
        ),
        (
            RecallGrantsVisibility::SubagentReadOnlyOnly,
            Some("sub-legit".to_string())
        )
    );
    assert_eq!(
        resolve_offline_recall_grants_visibility_for_caller(reauth_parent.clone(), None),
        (
            RecallGrantsVisibility::AllWorkspaceGrants,
            Some("__reauth__:REAUTH-01".to_string())
        )
    );
    assert_eq!(
        resolve_offline_recall_grants_visibility_for_caller(
            reauth_parent.clone(),
            Some("sub-legit")
        ),
        (
            RecallGrantsVisibility::SubagentReadOnlyOnly,
            Some("__reauth_sub__:REAUTH-01:sub-legit".to_string())
        )
    );
    for parent_caller in [human_parent, reauth_parent] {
        for reserved in [
            "__unverified_ancestry__:x",
            "__reauth__:REAUTH-01",
            "__reauth_sub__:REAUTH-01:sub",
        ] {
            let (vis, _) = resolve_offline_recall_grants_visibility_for_caller(
                parent_caller.clone(),
                Some(reserved),
            );
            assert_eq!(
                vis,
                RecallGrantsVisibility::None,
                "reserved prefix {reserved} must fail closed"
            );
        }
    }
    for bad_att in ["", "   ", "__reauth__:spoof"] {
        for ov in [None, Some("sub-legit")] {
            let (vis, scope) = resolve_offline_recall_grants_visibility_for_caller(
                GrantCallerIdentity::ReauthenticatedOrphanParent {
                    attestation_id: bad_att.to_string(),
                    workspace_ns: "ws:test0000000000000000000000000000".to_string(),
                },
                ov,
            );
            assert_eq!(
                vis,
                RecallGrantsVisibility::None,
                "empty/reserved attestation_id {bad_att:?} (override={ov:?}) must fail closed"
            );
            assert_eq!(
                scope.as_deref(),
                Some("__unverified_ancestry__:unattested_orphan")
            );
        }
    }

    // 3. QuarantinedSubagent fails closed to None if either OS trace or override is reserved.
    let (vis_sub_ok, trace_sub_ok) = resolve_offline_recall_grants_visibility_for_caller(
        GrantCallerIdentity::QuarantinedSubagent {
            origin_trace_id: "orch-sub-7".to_string(),
        },
        Some("client-other"),
    );
    assert_eq!(vis_sub_ok, RecallGrantsVisibility::SubagentReadOnlyOnly);
    assert_eq!(trace_sub_ok.as_deref(), Some("orch-sub-7"));

    let (vis_sub_res, _) = resolve_offline_recall_grants_visibility_for_caller(
        GrantCallerIdentity::QuarantinedSubagent {
            origin_trace_id: "__reauth__:REAUTH-01".to_string(),
        },
        None,
    );
    assert_eq!(vis_sub_res, RecallGrantsVisibility::None);
}
