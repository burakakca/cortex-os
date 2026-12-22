//! Direct human decision recording (`cortex decide`) gated on `/dev/tty` 4-digit CSPRNG PIN
//! and fail-closed `local_only` sensitivity default (`#40`).

#![forbid(unsafe_code)]

use super::advisory::maybe_emit_local_only_cloud_advisory;
use super::sig_verify::{
    canonical_hitl_decide_payload, resolve_decide_sig_material, verify_hitl_decide_sshsig,
    OwnedDecisionScopeTarget, CORTEX_HITL_DECIDE_NAMESPACE, MAINTAINER_SSHSIG_CHANNEL,
};
use super::{
    append_governance_audit_entry, ensure_registry_has_active_maintainers,
    ensure_target_within_workspace, resolve_events_db_path_for_conn,
};
use crate::cli::DecideArgs;
use crate::commands::adr_review_card::{
    GovernanceDigestBinding, build_decide_review_card_lines,
    verify_governance_and_db_unchanged_post_pin,
};
use crate::commands::common::{
    open_local_cli_engine, resolve_workspace_namespace, resolve_workspace_or_cwd,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::HumanTty;
use cortex_core::db::record_hitl_approval;
use cortex_core::{
    ApprovalAttestation, EpistemicStatus, GovernanceVerdict, HumanDecideRequest,
    MaintainersRegistry, NodeType, Reversibility, Sensitivity,
};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

/// Optional cryptographic signing parameters for `cortex decide` (`ADR-0004`).
#[derive(Debug, Clone, Default)]
pub struct DecideSigningOptions {
    pub signer: Option<String>,
    pub sign_key: Option<PathBuf>,
    pub sig: Option<String>,
    pub sig_file: Option<PathBuf>,
}

/// Resolved authorization outcome for `cortex decide`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecideAuthorization {
    pub reviewer_id: String,
    pub channel: String,
    pub signature: Option<String>,
}

/// Format an explicit `DF-07` hint when `--uid` is omitted for an ADR-titled decision.
pub(crate) fn format_missing_adr_uid_hint(
    explicit_uid: Option<&str>,
    title: &str,
    generated_uid: &str,
) -> Option<String> {
    if explicit_uid.is_some() {
        return None;
    }
    let trimmed = title.trim();
    if !trimmed
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ADR-"))
    {
        return None;
    }
    let token: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect::<String>()
        .to_ascii_uppercase();
    let recommended = if token.len() > 4 {
        token.as_str()
    } else {
        "ADR-XXXX"
    };
    Some(format!(
        "hint: `--uid` was omitted for ADR-titled decision `{trimmed}` (stored as `{generated_uid}`); pass `--uid {recommended}` so the SQLite UID stays aligned with Markdown frontmatter `uid:`."
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn authorize_decide_request(
    registry_opt: Option<&MaintainersRegistry>,
    scope_target: &OwnedDecisionScopeTarget,
    lock_quorum: usize,
    trust_utc: &str,
    verified_tty_channel: &str,
    payload: &str,
    signing: &DecideSigningOptions,
) -> Result<DecideAuthorization, (ExitCode, String)> {
    if let Err(msg) = ensure_registry_has_active_maintainers(registry_opt, trust_utc) {
        return Err((ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg));
    }

    let raw_sig_opt = resolve_decide_sig_material(
        signing.sig.as_deref(),
        signing.sig_file.as_deref(),
        signing.sign_key.as_deref(),
        payload,
    )?;

    if let Some(reg) = registry_opt {
        let effective_policy =
            reg.evaluate_effective_policy(&scope_target.as_target(), lock_quorum, trust_utc);

        // Uniform Invariant (`ADR-0004` Section 3): whenever `_genesis/maintainers.toml` is
        // present, unsigned `/dev/tty` (`local_human_tty`) NEVER authorizes `HUMAN_VERIFIED`
        // insertion — even when effective quorum == 1!
        let Some(raw_sig) = raw_sig_opt else {
            if effective_policy.effective_min_quorum > 1 {
                return Err((
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    format!(
                        "QUORUM_REQUIRED: workspace governance (`_genesis/maintainers.toml` / `policy.lock.json`) requires {} maintainer approvals for this decision; unsigned `cortex decide` is forbidden. Stage an ADR and co-sign with maintainer SSHSIGs (`cortex adr stamp --signer ... --sign-key ...`).",
                        effective_policy.effective_min_quorum
                    ),
                ));
            }
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                "UNAUTHORIZED_REVIEWER: `_genesis/maintainers.toml` is active; unsigned `/dev/tty` `cortex decide` is forbidden even at quorum 1 (`ADR-0004`). Provide a maintainer SSHSIG (`--signer` + `--sign-key`/`--sig-file`) or stage an ADR and sign with `cortex adr stamp`."
                    .to_string(),
            ));
        };

        let Some((verified_id, pem)) = verify_hitl_decide_sshsig(
            reg,
            payload,
            &raw_sig,
            signing.signer.as_deref(),
            trust_utc,
        ) else {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                "POLICY_TAMPER_DETECTED: maintainer SSHSIG verification failed for `cortex decide` (invalid signature, signer mismatch, or revoked key)"
                    .to_string(),
            ));
        };

        let approvers = vec![verified_id.clone()];
        match reg.evaluate_decision_signatures(
            &scope_target.as_target(),
            lock_quorum,
            trust_utc,
            &approvers,
            &[],
        ) {
            GovernanceVerdict::Approved { .. } => Ok(DecideAuthorization {
                reviewer_id: verified_id,
                channel: MAINTAINER_SSHSIG_CHANNEL.to_string(),
                signature: Some(pem),
            }),
            GovernanceVerdict::Vetoed { reason, .. } => Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!("VETOED: {reason}"),
            )),
            GovernanceVerdict::Denied {
                effective_policy,
                reason,
                ..
            } => {
                if effective_policy.effective_min_quorum > 1 {
                    Err((
                        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                        format!(
                            "QUORUM_REQUIRED: {reason}; `cortex decide` carries a single signature — stage an ADR and co-sign with `cortex adr stamp`."
                        ),
                    ))
                } else {
                    Err((
                        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                        format!("POLICY_DENIED: {reason}"),
                    ))
                }
            }
        }
    } else {
        // `_genesis/maintainers.toml` ABSENT (solo dev): permit `/dev/tty` PIN iff `lock_quorum <= 1`.
        if raw_sig_opt.is_some() {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                "POLICY_TAMPER_DETECTED: signature supplied without `_genesis/maintainers.toml`"
                    .to_string(),
            ));
        }
        if lock_quorum > 1 {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!(
                    "QUORUM_REQUIRED: workspace governance (`policy.lock.json`) requires {lock_quorum} maintainer approvals for this decision; `cortex decide` records a single unsigned approval. Stage it as an ADR and approve with maintainer SSHSIGs (`cortex approve --sig`)."
                ),
            ));
        }
        Ok(DecideAuthorization {
            reviewer_id: "local_human_tty".to_string(),
            channel: verified_tty_channel.to_string(),
            signature: None,
        })
    }
}

pub fn run_decide_cli_with_options(args: DecideArgs, signing: DecideSigningOptions) -> ExitCode {
    // Acquire verified controlling `/dev/tty` first so subagents, symlinked DBs, and headless
    // callers fail closed (`EXIT 78`) before reading workspace or database state.
    let human_tty = match HumanTty::acquire_for_db("cortex decide", args.db.as_deref()) {
        Ok(tty) => tty,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let rev = match args.reversibility.parse::<Reversibility>() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invalid --reversibility: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let sens = match args.sensitivity.parse::<Sensitivity>() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("invalid --sensitivity: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let ns = resolve_workspace_namespace(&ws, args.namespace.as_deref());
    if let Err(msg) = ensure_target_within_workspace(&ws, &ns) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    // Fail closed (`EXIT 78`) on ANY `policy.lock.json` tamper/drift (`ADR-0003`).
    let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let locked_egress_mode = policy_lock_opt
        .as_ref()
        .map(|lock| lock.effective_controls.egress_mode.as_str());

    // Fail closed on any `_genesis/maintainers.toml` tamper/parse error while capturing its digest
    // in the same `O_NOFOLLOW` read for post-PIN TOCTOU verification.
    let (registry_opt, maint_blake3) =
        match MaintainersRegistry::load_from_workspace_nofollow_with_blake3(&ws) {
            Ok(Some((r, d))) => (Some(r), Some(d)),
            Ok(None) => (None, None),
            Err(e) => {
                eprintln!("POLICY_TAMPER_DETECTED: failed reading `_genesis/maintainers.toml`: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
    let gov_binding =
        GovernanceDigestBinding::from_loaded(policy_lock_opt.as_ref(), maint_blake3);

    let explicit_uid = args.uid.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let trust_utc = monotonic_iso8601_utc();
    let scope_target = OwnedDecisionScopeTarget::from_raw(
        &args.body,
        rev,
        NodeType::Decision,
        EpistemicStatus::HumanVerified,
    );
    let lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1);

    let payload = canonical_hitl_decide_payload(explicit_uid, &ns, &args.title, &args.body, rev, sens);
    let mut auth = match authorize_decide_request(
        registry_opt.as_ref(),
        &scope_target,
        lock_quorum,
        &trust_utc,
        "__pending_tty_pin__",
        &payload,
        &signing,
    ) {
        Ok(a) => a,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    let (target_summary, review_card) = build_decide_review_card_lines(
        &ws,
        args.db.as_deref(),
        &ns,
        explicit_uid,
        &args.title,
        &args.body,
        rev,
        sens,
        &auth.reviewer_id,
        &trust_utc,
    );
    let verified_channel =
        match human_tty.confirm_with_context("cortex decide", &target_summary, &review_card) {
            Ok(ch) => ch,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
    if let Err(msg) =
        verify_governance_and_db_unchanged_post_pin(&ws, args.db.as_deref(), &gov_binding)
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if auth.reviewer_id == "local_human_tty" {
        auth.channel = verified_channel;
    }

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let now_iso = monotonic_iso8601_utc();

    let req = HumanDecideRequest {
        uid_opt: explicit_uid,
        node_type: NodeType::Decision,
        title: &args.title,
        body: &args.body,
        reversibility: rev,
        sensitivity: Some(sens),
        namespace: &ns,
        now_iso: &now_iso,
        review_horizon_days: 180,
    };

    let attestation = if auth.channel == MAINTAINER_SSHSIG_CHANNEL {
        ApprovalAttestation::SshSig {
            reviewer_id: auth.reviewer_id.clone(),
            signature: auth.signature.clone().unwrap_or_default(),
            namespace: CORTEX_HITL_DECIDE_NAMESPACE.to_string(),
        }
    } else {
        ApprovalAttestation::TtyPin {
            reviewer_id: auth.reviewer_id.clone(),
            pin_nonce_hash: blake3::hash(
                format!("tty-decide:{}:{now_iso}:{}", auth.reviewer_id, auth.channel).as_bytes(),
            )
            .to_hex()
            .to_string(),
        }
    };

    match engine.human_decide_attested(&req, &attestation) {
        Ok(rec) => {
            let events_db = engine
                .cortex_pool()
                .acquire()
                .ok()
                .and_then(|conn| {
                    let ev = resolve_events_db_path_for_conn(&conn);
                    let _ = record_hitl_approval(
                        &conn,
                        &format!("DECIDE-{}", rec.uid),
                        &auth.reviewer_id,
                        &auth.channel,
                        auth.signature.as_deref(),
                        &now_iso,
                    );
                    ev
                });
            let _ = engine.persist_snapshot();
            if let Err(msg) = append_governance_audit_entry(
                events_db.as_deref(),
                &auth.reviewer_id,
                "HITL_DECIDE",
                Some(&rec.uid),
                &rec.namespace,
                json!({
                    "title": rec.title,
                    "epistemic_status": rec.epistemic_status.as_str(),
                    "reversibility": rec.reversibility.as_str(),
                    "sensitivity": rec.sensitivity.as_str(),
                    "verification_channel": auth.channel,
                }),
                &now_iso,
            ) {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            if let Some(hint) = format_missing_adr_uid_hint(explicit_uid, &args.title, &rec.uid) {
                eprintln!("{hint}");
            }
            maybe_emit_local_only_cloud_advisory(
                &ws,
                "cortex decide",
                rec.sensitivity,
                locked_egress_mode,
            );
            if args.json {
                println!(
                    "{}",
                    json!({
                        "uid": rec.uid,
                        "namespace": rec.namespace,
                        "reviewer": auth.reviewer_id,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "reversibility": rec.reversibility.as_str(),
                        "verification_channel": auth.channel
                    })
                );
            } else {
                println!(
                    "cortex decide: recorded {} ({}, sensitivity={}, namespace={})",
                    rec.uid,
                    rec.epistemic_status.as_str(),
                    rec.sensitivity.as_str(),
                    rec.namespace
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex decide failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::governance::sig_verify::sign_hitl_decide_ssh_keygen;
    use cortex_core::maintainers::create_private_sshsig_tmp_dir;
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(name);
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success());
        let pub_s = fs::read_to_string(kp.with_extension("pub"))
            .expect("read pub")
            .trim()
            .to_string();
        (kp, pub_s)
    }

    #[test]
    fn decide_closes_quorum1_unsigned_tty_bypass_and_supports_signed_decide_and_df07_hint() {
        let dir = create_private_sshsig_tmp_dir("cx_decide_test").expect("tmp dir");
        let (priv_a, pub_a) = gen_key(&dir, "alice");
        let (priv_ui, pub_ui) = gen_key(&dir, "carol");

        let reg = MaintainersRegistry::from_toml_str(&format!(
            "version = \"1\"\n\
             quorum_two_way_door = 1\n\
             quorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"security\"\npubkey = \"{pub_a}\"\n\n\
             [[maintainers]]\nid = \"carol\"\nname = \"Carol\"\nrole = \"frontend\"\npubkey = \"{pub_ui}\"\nscopes = [\"crates/ui/**\"]\n"
        ))
        .expect("parse registry");

        let trust_utc = "2026-11-26T12:00:00Z";
        let scope = OwnedDecisionScopeTarget::from_raw(
            "path_globs: [crates/auth/**]\nUse Ed25519.",
            Reversibility::TwoWayDoor,
            NodeType::Decision,
            EpistemicStatus::HumanVerified,
        );
        let payload = canonical_hitl_decide_payload(
            Some("ADR-0099"),
            "proj:demo",
            "ADR-0099 Auth",
            "path_globs: [crates/auth/**]\nUse Ed25519.",
            Reversibility::TwoWayDoor,
            Sensitivity::LocalOnly,
        );

        // 1. Quorum-1 with `maintainers.toml` present: unsigned `/dev/tty` MUST fail closed!
        let (code, msg) = authorize_decide_request(
            Some(&reg),
            &scope,
            1,
            trust_utc,
            "tty_pin_verified",
            &payload,
            &DecideSigningOptions::default(),
        )
        .expect_err("unsigned decide with maintainers.toml must fail even at quorum 1");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(msg.contains("UNAUTHORIZED_REVIEWER"), "{msg}");

        // 2. Signed by out-of-scope `carol` -> refused (`POLICY_DENIED`).
        let carol_opts = DecideSigningOptions {
            signer: Some("carol".into()),
            sign_key: Some(priv_ui),
            ..Default::default()
        };
        let (c_code, c_msg) = authorize_decide_request(
            Some(&reg),
            &scope,
            1,
            trust_utc,
            "tty_pin_verified",
            &payload,
            &carol_opts,
        )
        .expect_err("out-of-scope signer must fail");
        assert_eq!(c_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(c_msg.contains("POLICY_DENIED"), "{c_msg}");

        // 3. Signed by global active `alice` for two_way_door (quorum 1) -> authorized!
        let alice_sig = sign_hitl_decide_ssh_keygen(&priv_a, &payload).expect("sign decide");
        let alice_opts = DecideSigningOptions {
            signer: Some("alice".into()),
            sig: Some(alice_sig),
            ..Default::default()
        };
        let auth = authorize_decide_request(
            Some(&reg),
            &scope,
            1,
            trust_utc,
            "tty_pin_verified",
            &payload,
            &alice_opts,
        )
        .expect("signed global maintainer succeeds at quorum 1");
        assert_eq!(auth.reviewer_id, "alice");
        assert_eq!(auth.channel, MAINTAINER_SSHSIG_CHANNEL);

        // 4. Solo dev (`maintainers.toml` absent): lock_quorum=1 allowed; lock_quorum=2 refused!
        let solo = authorize_decide_request(
            None,
            &scope,
            1,
            trust_utc,
            "tty_pin_verified",
            &payload,
            &DecideSigningOptions::default(),
        )
        .expect("solo quorum 1 permitted");
        assert_eq!(solo.reviewer_id, "local_human_tty");

        let (q_code, q_msg) = authorize_decide_request(
            None,
            &scope,
            2,
            trust_utc,
            "tty_pin_verified",
            &payload,
            &DecideSigningOptions::default(),
        )
        .expect_err("solo lock_quorum=2 must fail closed");
        assert_eq!(q_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(q_msg.contains("QUORUM_REQUIRED"), "{q_msg}");

        // 5. `DF-07` hint checks.
        let hint = format_missing_adr_uid_hint(None, "ADR-0004 Domain-Scoped RBAC", "DEC-ABCDEF123456")
            .expect("must emit hint when --uid omitted on ADR- title");
        assert!(hint.contains("--uid ADR-0004"), "{hint}");
        assert!(format_missing_adr_uid_hint(Some("ADR-0004"), "ADR-0004 Domain-Scoped RBAC", "ADR-0004").is_none());
        assert!(format_missing_adr_uid_hint(None, "Use bounded queues", "DEC-111").is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
