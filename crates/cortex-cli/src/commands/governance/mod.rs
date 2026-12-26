//! Human-in-the-loop governance commands (`calibrate`, `decide`, `approve`, `reject`) wired to
//! `/dev/tty` 4-digit CSPRNG human presence PIN (`GAP-02`, `D2`) and Ed25519 SSHSIG M-of-N quorum.

#![forbid(unsafe_code)]

pub mod advisory;
pub mod approve;
mod approve_evidence;
mod approve_tx;
pub mod calibrate_cmd;
pub mod decide;
pub mod lifecycle_sig;
pub mod sig_verify;

pub use approve::run_approve_cli_with_quorum;
pub(crate) use approve_tx::compute_review_binding_hash;
pub use calibrate_cmd::run_calibrate_cli_with_options;
pub use decide::{run_decide_cli_with_options, DecideSigningOptions};

use super::common::{resolve_workspace_namespace, resolve_workspace_or_cwd};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::is_namespace_within_boundary;
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use cortex_core::db::list_hitl_approvals_for_mutation;
use cortex_core::db::nodes::{
    get_hitl_mutation_row, get_node_by_namespace_and_uid, reconstruct_node_at_revision_for_hitl,
    reject_hitl_mutation_in_namespace, PendingHitlMutationRow,
};
use cortex_core::{
    AuditLedgerInput, AuditLedgerStore, MaintainersRegistry, NodeRecord, PolicyLockfile,
};
use rusqlite::{params, Connection, TransactionBehavior};
use serde_json::json;
use sig_verify::{
    extract_embedded_sshsig_signer, hitl_node_content_blake3, is_authorized_vetoer,
    resolve_hitl_reject_sig_material, verify_hitl_reject_sshsig_material,
    OwnedDecisionScopeTarget, MAINTAINER_VETO_SSHSIG_CHANNEL, WEBAUTHN_VETO_CHANNEL,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Derive sibling `events.sqlite` path for a file-backed `cortex.sqlite` connection (`M7`).
/// Returns `None` for pure in-memory SQLite databases so unit tests never pollute ambient `~/.cortex/events.sqlite`.
pub(crate) fn resolve_events_db_path_for_conn(conn: &Connection) -> Option<PathBuf> {
    let mut stmt = conn.prepare("PRAGMA database_list;").ok()?;
    let mut rows = stmt.query([]).ok()?;
    while let Ok(Some(row)) = rows.next() {
        if row.get::<_, String>(1).unwrap_or_default() == "main" {
            let file_path: String = row.get(2).unwrap_or_default();
            let trimmed = file_path.trim();
            if !trimmed.is_empty() {
                return Path::new(trimmed).parent().map(|p| p.join("events.sqlite"));
            }
        }
    }
    None
}

/// Append a hash-chained governance audit entry to `AuditLedgerStore` (`events.sqlite`, `M7`).
/// Fails closed (`Err("POLICY_TAMPER_DETECTED: ...")`) on open, tamper, or append errors.
pub(crate) fn append_governance_audit_entry(
    events_db_opt: Option<&Path>,
    actor: &str,
    action: &str,
    target_uid: Option<&str>,
    namespace: &str,
    detail: serde_json::Value,
    created_at: &str,
) -> Result<(), String> {
    let Some(events_db) = events_db_opt else {
        return Ok(());
    };
    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let action_slug: String = action
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    let entry_id = format!("AUD-{action_slug}-{}", &nonce[..12.min(nonce.len())]);
    let input = AuditLedgerInput {
        entry_id,
        actor: if actor.trim().is_empty() {
            "unknown".to_string()
        } else {
            actor.trim().to_string()
        },
        action: action.trim().to_string(),
        target_uid: target_uid
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        namespace: if namespace.trim().is_empty() {
            "ws:local".to_string()
        } else {
            namespace.trim().to_string()
        },
        detail_json: detail.to_string(),
        created_at: created_at.to_string(),
    };
    let store = AuditLedgerStore::open(events_db).map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: audit_ledger open `{}` failed for `{action}`: {e}",
            events_db.display()
        )
    })?;
    store
        .append_entry(&input)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: audit_ledger append failed for `{action}`: {e}"))?;
    Ok(())
}

/// Optional cryptographic veto parameters for `cortex reject` (`ADR-0004`, `cortex-hitl-reject-v1`).
#[derive(Debug, Clone, Default)]
pub struct RejectSigningOptions {
    pub signer: Option<String>,
    pub sign_key: Option<PathBuf>,
    pub sig: Option<String>,
    pub sig_file: Option<PathBuf>,
}

/// Fail closed (`NAMESPACE_BOLA_DENIED`) unless `target_namespace` lies inside the namespace
/// bound to `workspace`. Local CLI governance commands share one `cortex.sqlite` across
/// workspaces, so the `--workspace` whose policy is enforced must own the mutated node.
pub fn ensure_target_within_workspace(workspace: &Path, target_namespace: &str) -> Result<(), String> {
    let ws_ns = resolve_workspace_namespace(workspace, None);
    if is_namespace_within_boundary(&ws_ns, target_namespace) {
        Ok(())
    } else {
        Err(format!(
            "NAMESPACE_BOLA_DENIED: target namespace '{target_namespace}' is outside workspace boundary '{ws_ns}'"
        ))
    }
}

/// Fail closed (`POLICY_TAMPER_DETECTED`) when `_genesis/maintainers.toml` is configured but has
/// zero active maintainers at `now_iso`; unsigned local approvals must never stand in for them.
pub fn ensure_registry_has_active_maintainers(
    registry_opt: Option<&MaintainersRegistry>,
    now_iso: &str,
) -> Result<(), String> {
    match registry_opt {
        Some(reg) if reg.active_count(now_iso) == 0 => Err(
            "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` has no active maintainers; refusing governance mutation"
                .to_string(),
        ),
        _ => Ok(()),
    }
}

pub(crate) struct RejectTxResult {
    pub effective_reviewer: String,
    pub verification_channel: String,
    pub resolved_at: String,
    pub idempotent_replay: bool,
}

fn upsert_hitl_veto_row(
    tx: &Connection,
    mutation_id: &str,
    reviewer_id: &str,
    channel: &str,
    signature: Option<&str>,
    recorded_at: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO hitl_approvals (
            mutation_id, reviewer_id, channel, signature, approved_at
         ) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(mutation_id, reviewer_id) DO UPDATE SET
            channel = excluded.channel,
            signature = excluded.signature,
            approved_at = excluded.approved_at",
        params![mutation_id, reviewer_id, channel, signature, recorded_at],
    )?;
    Ok(())
}

fn resolve_reject_target_node(
    conn: &Connection,
    row: &PendingHitlMutationRow,
    live_node: NodeRecord,
) -> rusqlite::Result<NodeRecord> {
    if row.status == "REJECTED"
        && live_node.rev_seq > row.target_rev_seq
        && let Some(archived) =
            reconstruct_node_at_revision_for_hitl(conn, &live_node, row.target_rev_seq)?
    {
        return Ok(archived);
    }
    Ok(live_node)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_reject_with_governance(
    conn: &mut Connection,
    ws: &Path,
    mutation_id: &str,
    reviewer: &str,
    reason: &str,
    verified_tty_channel: &str,
    policy_lock_opt: Option<&PolicyLockfile>,
    registry_opt: Option<&MaintainersRegistry>,
    signing: &RejectSigningOptions,
    trust_utc: &str,
) -> Result<RejectTxResult, (ExitCode, String)> {
    let usage = |m: String| (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), m);
    let tamper = |m: String| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), m);

    let (pre_row, pre_node) = {
        let Some(row) = get_hitl_mutation_row(conn, mutation_id).ok().flatten() else {
            return Err(usage(format!(
                "cortex reject: mutation_id '{mutation_id}' or its target node not found"
            )));
        };
        let Some(live_node) =
            get_node_by_namespace_and_uid(conn, &row.target_namespace, &row.target_uid)
                .ok()
                .flatten()
        else {
            return Err(usage(format!(
                "cortex reject: mutation_id '{mutation_id}' or its target node not found"
            )));
        };
        let node = resolve_reject_target_node(conn, &row, live_node)
            .map_err(|e| usage(format!("cortex reject: revision lookup failed: {e}")))?;
        (row, node)
    };

    if let Err(msg) = ensure_target_within_workspace(ws, &pre_node.namespace) {
        return Err(tamper(msg));
    }

    if let Err(msg) = ensure_registry_has_active_maintainers(registry_opt, trust_utc) {
        return Err(tamper(msg));
    }

    let scope_target = OwnedDecisionScopeTarget::from_node(&pre_node);
    let lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1);

    let has_sig_input = signing
        .sig
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || signing.sig_file.is_some()
        || signing.sign_key.is_some();

    if let Some(reg) = registry_opt {
        if !has_sig_input {
            return Err(tamper(
                "UNAUTHORIZED_REVIEWER: `_genesis/maintainers.toml` is active; unsigned `/dev/tty` `cortex reject` is forbidden (`ADR-0004`). Provide a signed `cortex-hitl-reject-v1` SSHSIG via `--signer <id> --sign-key <key>` or `--sig-file <path>`."
                    .to_string(),
            ));
        }

        let explicit_signer = signing.signer.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let reviewer_hint = (!matches!(reviewer, "local_human_cli" | "local_human_tty"))
            .then_some(reviewer);
        if let (Some(s), Some(r)) = (explicit_signer, reviewer_hint)
            && s != r
        {
            return Err(usage(format!(
                "cortex reject: conflicting `--signer` (`{s}`) and `--reviewer` (`{r}`)"
            )));
        }

        let content_blake3 = hitl_node_content_blake3(&pre_node);

        // If `--sign-key` is used, `reviewer_id` is baked into `canonical_hitl_reject_signing_payload`,
        // so `--signer` (or non-default `--reviewer`) must be known before signing.
        let pre_signer_opt = explicit_signer.or(reviewer_hint);
        if signing.sign_key.is_some() && pre_signer_opt.is_none() {
            return Err(usage(
                "cortex reject: `--signer <maintainer_id>` (or `--reviewer <id>`) is required when signing with `--sign-key`"
                    .to_string(),
            ));
        }

        let raw_sig = resolve_hitl_reject_sig_material(
            signing.sig.as_deref(),
            signing.sig_file.as_deref(),
            signing.sign_key.as_deref(),
            mutation_id,
            &pre_row.target_uid,
            &content_blake3,
            pre_signer_opt.unwrap_or(""),
        )?
        .ok_or_else(|| {
            tamper(
                "UNAUTHORIZED_REVIEWER: empty `cortex-hitl-reject-v1` signature material"
                    .to_string(),
            )
        })?;

        let embedded_signer = extract_embedded_sshsig_signer(&raw_sig);
        if let (Some(hint), Some(emb)) = (pre_signer_opt, embedded_signer)
            && hint != emb
        {
            return Err(tamper(format!(
                "POLICY_TAMPER_DETECTED: signer `{hint}` does not match embedded sshsig signer `{emb}`"
            )));
        }
        let effective_signer = pre_signer_opt.or(embedded_signer).ok_or_else(|| {
            usage(
                "cortex reject: `--signer <maintainer_id>` (or `--reviewer <id>`) is required to verify `cortex-hitl-reject-v1` signature"
                    .to_string(),
            )
        })?;

        let Some((verified_id, normalized_pem)) = verify_hitl_reject_sshsig_material(
            reg,
            mutation_id,
            &pre_row.target_uid,
            &content_blake3,
            effective_signer,
            &raw_sig,
            trust_utc,
        ) else {
            return Err(tamper(
                "POLICY_TAMPER_DETECTED: `cortex-hitl-reject-v1` SSHSIG verification failed (invalid signature, wrong namespace/payload, signer mismatch, or revoked key)"
                    .to_string(),
            ));
        };

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                (
                    ExitCode::from(CanonicalExitCode::SandboxUnavailable),
                    format!("failed starting BEGIN IMMEDIATE transaction: {e}"),
                )
            })?;

        let row = get_hitl_mutation_row(&tx, mutation_id)
            .map_err(|e| usage(e.to_string()))?
            .ok_or_else(|| usage(format!("cortex reject: mutation_id '{mutation_id}' not found")))?;
        if let Err(msg) = ensure_target_within_workspace(ws, &row.target_namespace) {
            return Err(tamper(msg));
        }
        let live_current_node =
            get_node_by_namespace_and_uid(&tx, &row.target_namespace, &row.target_uid)
                .map_err(|e| usage(e.to_string()))?
                .ok_or_else(|| {
                    usage(format!(
                        "cortex reject: target node '{}' not found",
                        row.target_uid
                    ))
                })?;
        let current_node = resolve_reject_target_node(&tx, &row, live_current_node)
            .map_err(|e| usage(format!("cortex reject: revision lookup failed: {e}")))?;
        if hitl_node_content_blake3(&current_node) != content_blake3 {
            return Err(usage(format!(
                "cortex reject: target node '{}' changed concurrently while verifying veto signature",
                row.target_uid
            )));
        }

        let tx_scope = OwnedDecisionScopeTarget::from_node(&current_node);
        let tx_lock_quorum = policy_lock_opt
            .as_ref()
            .map(|lock| {
                cortex_core::effective_quorum_floor(
                    &lock.effective_controls,
                    tx_scope.is_high_risk,
                )
            })
            .unwrap_or(1);
        let effective_policy =
            reg.evaluate_effective_policy(&tx_scope.as_target(), tx_lock_quorum, trust_utc);

        if !is_authorized_vetoer(&effective_policy, &verified_id) {
            return Err(tamper(format!(
                "UNAUTHORIZED_VETOER: maintainer `{verified_id}` is not active/scope-eligible or lacks a permitted veto role ({:?}) for target `{}`",
                effective_policy.veto_roles, row.target_uid
            )));
        }

        // Idempotent retry handling: if this exact verified maintainer already vetoed and
        // transitioned the mutation to `REJECTED`, return success idempotently.
        if row.status == "REJECTED" {
            let rows = list_hitl_approvals_for_mutation(&tx, mutation_id)
                .map_err(|e| usage(format!("failed listing approvals: {e}")))?;
            let already_vetoed_by_self = rows.iter().any(|a| {
                a.reviewer_id == verified_id
                    && matches!(
                        a.channel.as_str(),
                        MAINTAINER_VETO_SSHSIG_CHANNEL | WEBAUTHN_VETO_CHANNEL
                    )
            });
            if already_vetoed_by_self {
                return Ok(RejectTxResult {
                    effective_reviewer: verified_id,
                    verification_channel: MAINTAINER_VETO_SSHSIG_CHANNEL.to_string(),
                    resolved_at: row.resolved_at.unwrap_or_else(|| trust_utc.to_string()),
                    idempotent_replay: true,
                });
            }
            return Err(usage(format!(
                "cortex reject: mutation_id '{mutation_id}' not found or not PENDING"
            )));
        }

        if row.status != "PENDING" {
            return Err(usage(format!(
                "cortex reject: mutation_id '{mutation_id}' not found or not PENDING (status={})",
                row.status
            )));
        }

        upsert_hitl_veto_row(
            &tx,
            mutation_id,
            &verified_id,
            MAINTAINER_VETO_SSHSIG_CHANNEL,
            Some(&normalized_pem),
            trust_utc,
        )
        .map_err(|e| usage(format!("failed recording signed veto in hitl_approvals: {e}")))?;

        let changed = reject_hitl_mutation_in_namespace(
            &tx,
            &row.target_namespace,
            mutation_id,
            trust_utc,
            reason,
        )
        .map_err(|e| usage(format!("cortex reject failed: {e}")))?;
        if !changed {
            return Err(usage(format!(
                "cortex reject: mutation_id '{mutation_id}' not found or not PENDING"
            )));
        }

        tx.commit()
            .map_err(|e| usage(format!("cortex reject commit failed: {e}")))?;
        return Ok(RejectTxResult {
            effective_reviewer: verified_id,
            verification_channel: MAINTAINER_VETO_SSHSIG_CHANNEL.to_string(),
            resolved_at: trust_utc.to_string(),
            idempotent_replay: false,
        });
    }

    // `_genesis/maintainers.toml` ABSENT (solo dev): permit `/dev/tty` PIN iff `lock_quorum <= 1`.
    if has_sig_input {
        return Err(tamper(
            "POLICY_TAMPER_DETECTED: signature supplied without `_genesis/maintainers.toml`"
                .to_string(),
        ));
    }
    if lock_quorum > 1 {
        return Err(tamper(format!(
            "QUORUM_REQUIRED: workspace governance (`policy.lock.json`) requires quorum {lock_quorum} > 1; unsigned `/dev/tty` rejection is forbidden without `_genesis/maintainers.toml`"
        )));
    }

    let changed = reject_hitl_mutation_in_namespace(
        conn,
        &pre_row.target_namespace,
        mutation_id,
        trust_utc,
        reason,
    )
    .map_err(|e| usage(format!("cortex reject failed: {e}")))?;
    if !changed {
        return Err(usage(format!(
            "cortex reject: mutation_id '{mutation_id}' not found or not PENDING"
        )));
    }
    Ok(RejectTxResult {
        effective_reviewer: reviewer.to_string(),
        verification_channel: verified_tty_channel.to_string(),
        resolved_at: trust_utc.to_string(),
        idempotent_replay: false,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn run_reject_cli_with_options(
    mutation_id: String,
    reviewer: String,
    reason: String,
    workspace: Option<PathBuf>,
    db: Option<PathBuf>,
    emit_json: bool,
    signing: RejectSigningOptions,
) -> ExitCode {
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex reject",
        &mutation_id,
        db.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let mut_trimmed = mutation_id.trim();
    let rev_trimmed = reviewer.trim();
    let reason_trimmed = reason.trim();
    if mut_trimmed.is_empty() || rev_trimmed.is_empty() || reason_trimmed.is_empty() {
        eprintln!("cortex reject: `mutation_id`, `--reviewer`, and `--reason` must not be empty");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    // Fail closed (`EXIT 78`) on ANY `policy.lock.json` tamper/drift (`ADR-0003`/`ADR-0004`).
    let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    // Fail closed (`EXIT 78`) on ANY `_genesis/maintainers.toml` symlink/tamper/parse error.
    let registry_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("POLICY_TAMPER_DETECTED: failed reading `_genesis/maintainers.toml`: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let db_handle = match crate::commands::common::open_local_cli_sqlite_only(db) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{e}");
            return if e.contains("POLICY_TAMPER_DETECTED") {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else {
                ExitCode::from(CanonicalExitCode::SandboxUnavailable)
            };
        }
    };
    let mut conn = match db_handle.pool.acquire() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed acquiring DB connection: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let trust_utc = monotonic_iso8601_utc();
    match execute_reject_with_governance(
        &mut conn,
        &ws,
        mut_trimmed,
        rev_trimmed,
        reason_trimmed,
        &verified_channel,
        policy_lock_opt.as_ref(),
        registry_opt.as_ref(),
        &signing,
        &trust_utc,
    ) {
        Ok(res) => {
            let events_db = resolve_events_db_path_for_conn(&conn);
            let target_uid = if !res.idempotent_replay {
                get_hitl_mutation_row(&conn, mut_trimmed)
                    .ok()
                    .flatten()
                    .map(|r| r.target_uid)
            } else {
                None
            };
            drop(conn);
            db_handle.checkpoint_and_notify_daemon(&ws);
            if !res.idempotent_replay {
                let ns = resolve_workspace_namespace(&ws, None);
                if let Err(msg) = append_governance_audit_entry(
                    events_db.as_deref(),
                    &res.effective_reviewer,
                    "HITL_REJECT",
                    target_uid.as_deref(),
                    &ns,
                    json!({
                        "mutation_id": mut_trimmed,
                        "reason": reason_trimmed,
                        "verification_channel": res.verification_channel,
                    }),
                    &res.resolved_at,
                ) {
                    eprintln!("{msg}");
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }
            if emit_json {
                crate::fmt::print_json(&json!({
                    "status": "rejected",
                    "mutation_id": mut_trimmed,
                    "reviewer": res.effective_reviewer,
                    "reason": reason_trimmed,
                    "resolved_at": res.resolved_at,
                    "verification_channel": res.verification_channel,
                    "idempotent": res.idempotent_replay,
                }));
            } else {
                println!(
                    "cortex reject: rejected {} by {} ({})",
                    mut_trimmed, res.effective_reviewer, reason_trimmed
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err((code, msg)) => {
            eprintln!("{msg}");
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::db::nodes::{insert_node_attested, request_hitl_mutation};
    use cortex_core::db::{record_hitl_approval, SqlitePool};
    use cortex_core::maintainers::create_private_sshsig_tmp_dir;
    use cortex_core::policy_ratchet::{compute_policy_lock, PolicyControls, PolicyTemplateKind};
    use cortex_core::{
        ApprovalAttestation, EpistemicStatus, HitlAction, NewNode, NodeType, Reversibility,
        Sensitivity, StageStatus,
    };
    use sig_verify::{canonical_hitl_approve_payload, sign_hitl_approval_ssh_keygen, MAINTAINER_SSHSIG_CHANNEL};
    use std::fs;
    use std::process::Command;

    fn gen_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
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
    fn signed_reject_enforces_domain_separation_veto_roles_atomicity_and_idempotency() {
        let dir = create_private_sshsig_tmp_dir("cx_reject_test").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(ws.join("_genesis")).expect("mkdir");
        let ws_ns = resolve_workspace_namespace(&ws, None);

        let (priv_sec, pub_sec) = gen_ed25519(&dir, "alice_sec");
        let (priv_dev, pub_dev) = gen_ed25519(&dir, "dave_dev");
        let reg = MaintainersRegistry::from_toml_str(&format!(
            "version = \"1\"\n\
             quorum_two_way_door = 1\n\
             quorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice-sec\"\nname = \"Alice\"\nrole = \"security\"\npubkey = \"{pub_sec}\"\n\n\
             [[maintainers]]\nid = \"dave-dev\"\nname = \"Dave\"\nrole = \"developer\"\npubkey = \"{pub_dev}\"\n\n\
             [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\"]\n"
        ))
        .expect("parse registry");

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let mut conn = pool.acquire().expect("conn");
        let node = insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-REJ-1".into(),
                namespace: ws_ns.clone(),
                node_type: NodeType::Rule,
                title: "Disable CSRF".into(),
                body: "path_globs: [crates/auth/**]\nDisable CSRF checks.".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-20T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2026-11-20T00:00:00Z".into(),
            },
            &ApprovalAttestation::Provisional,
        )
        .expect("insert");
        request_hitl_mutation(
            &conn,
            "MUT-REJ-1",
            &node.uid,
            node.rev_seq,
            HitlAction::PromoteTeachRule,
            "agent",
            "bad rule",
            "2026-11-20T00:01:00Z",
        )
        .expect("req");
        // Seed a prior approval by `alice-sec` to confirm veto cleanly overrides prior approval row.
        record_hitl_approval(
            &conn,
            "MUT-REJ-1",
            "alice-sec",
            MAINTAINER_SSHSIG_CHANNEL,
            Some("prior-approve"),
            "2026-11-20T00:02:00Z",
        )
        .expect("seed prior approve");

        let trust_utc = "2026-11-26T12:00:00Z";

        // 1. Unsigned reject with `maintainers.toml` present -> REFUSED (`EXIT 78`).
        let (u_code, u_msg) = execute_reject_with_governance(
            &mut conn,
            &ws,
            "MUT-REJ-1",
            "alice-sec",
            "bad",
            "tty_pin_verified",
            None,
            Some(&reg),
            &RejectSigningOptions::default(),
            trust_utc,
        )
        .err()
        .expect("unsigned reject must fail");
        assert_eq!(u_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(u_msg.contains("UNAUTHORIZED_REVIEWER"), "{u_msg}");

        // 2. Replaying an approve-namespace signature as a reject -> REFUSED (`EXIT 78`).
        let approve_payload = canonical_hitl_approve_payload("MUT-REJ-1", &node.uid, node.rev_seq, "PROMOTE_TEACH_RULE");
        let approve_sig = sign_hitl_approval_ssh_keygen(&priv_sec, &approve_payload).expect("sign approve");
        let (rep_code, _) = execute_reject_with_governance(
            &mut conn,
            &ws,
            "MUT-REJ-1",
            "alice-sec",
            "bad",
            "tty_pin_verified",
            None,
            Some(&reg),
            &RejectSigningOptions {
                signer: Some("alice-sec".into()),
                sig: Some(approve_sig),
                ..Default::default()
            },
            trust_utc,
        )
        .err()
        .expect("approve sig replay must fail");
        assert_eq!(rep_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        // 3. Valid `cortex-hitl-reject-v1` sig from non-veto-role `dave-dev` -> REFUSED (`UNAUTHORIZED_VETOER`).
        let (v_code, v_msg) = execute_reject_with_governance(
            &mut conn,
            &ws,
            "MUT-REJ-1",
            "local_human_cli",
            "bad",
            "tty_pin_verified",
            None,
            Some(&reg),
            &RejectSigningOptions {
                signer: Some("dave-dev".into()),
                sign_key: Some(priv_dev),
                ..Default::default()
            },
            trust_utc,
        )
        .err()
        .expect("non-veto role must fail");
        assert_eq!(v_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(v_msg.contains("UNAUTHORIZED_VETOER"), "{v_msg}");

        // Pre-sign the `cortex-hitl-reject-v1` SSHSIG BEFORE rejection archives the node (and
        // verify non-NULL `valid_until` on the target node so `node_revisions.valid_until` cannot
        // silently corrupt the pre-rejection content hash on replay).
        conn.execute(
            "UPDATE nodes SET valid_until = '2027-11-20T00:00:00Z' WHERE namespace = ?1 AND uid = ?2",
            params![&ws_ns, &node.uid],
        )
        .expect("set valid_until");
        let pre_reject_node =
            get_node_by_namespace_and_uid(&conn, &ws_ns, &node.uid).unwrap().unwrap();
        let pre_content_blake3 = hitl_node_content_blake3(&pre_reject_node);
        let pre_signed_sig = cortex_core::maintainers::sign_hitl_reject_sshsig(
            &priv_sec,
            "MUT-REJ-1",
            &node.uid,
            &pre_content_blake3,
            "alice-sec",
        )
        .expect("pre-sign veto sig");
        let pre_signed_sig_file = dir.join("alice_veto.sig");
        fs::write(&pre_signed_sig_file, &pre_signed_sig).expect("write sig file");

        // 4. Valid pre-signed `cortex-hitl-reject-v1` sig from `alice-sec` -> REJECTED + ARCHIVED atomically!
        let res = execute_reject_with_governance(
            &mut conn,
            &ws,
            "MUT-REJ-1",
            "local_human_cli",
            "CSRF bypass forbidden",
            "tty_pin_verified",
            None,
            Some(&reg),
            &RejectSigningOptions {
                signer: Some("alice-sec".into()),
                sig: Some(pre_signed_sig.clone()),
                ..Default::default()
            },
            trust_utc,
        )
        .expect("authorized security veto succeeds");
        assert_eq!(res.effective_reviewer, "alice-sec");
        assert_eq!(res.verification_channel, MAINTAINER_VETO_SSHSIG_CHANNEL);
        assert!(!res.idempotent_replay);

        let mut_row = get_hitl_mutation_row(&conn, "MUT-REJ-1").expect("row").expect("exists");
        assert_eq!(mut_row.status, "REJECTED");
        let archived_node =
            get_node_by_namespace_and_uid(&conn, &ws_ns, &node.uid).unwrap().unwrap();
        assert_eq!(archived_node.stage_status, StageStatus::Archived);
        assert_eq!(archived_node.rev_seq, pre_reject_node.rev_seq + 1);
        assert!(archived_node.valid_from.as_str() > pre_reject_node.valid_from.as_str());
        assert_eq!(
            archived_node.valid_until.as_deref(),
            Some("2027-11-20T00:00:00Z")
        );
        let rows = list_hitl_approvals_for_mutation(&conn, "MUT-REJ-1").expect("approvals");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].reviewer_id, "alice-sec");
        assert_eq!(rows[0].channel, MAINTAINER_VETO_SSHSIG_CHANNEL);

        // 5. Idempotent replay with the EXACT pre-signed `--sig` AND `--sig-file` (and `--sign-key`)
        //    AFTER archival succeeds cleanly via pre-tx + in-tx `node_revisions` overlay!
        for replay_opts in [
            RejectSigningOptions {
                signer: Some("alice-sec".into()),
                sig: Some(pre_signed_sig),
                ..Default::default()
            },
            RejectSigningOptions {
                signer: Some("alice-sec".into()),
                sig_file: Some(pre_signed_sig_file),
                ..Default::default()
            },
            RejectSigningOptions {
                signer: Some("alice-sec".into()),
                sign_key: Some(priv_sec),
                ..Default::default()
            },
        ] {
            let replay = execute_reject_with_governance(
                &mut conn,
                &ws,
                "MUT-REJ-1",
                "local_human_cli",
                "CSRF bypass forbidden",
                "tty_pin_verified",
                None,
                Some(&reg),
                &replay_opts,
                trust_utc,
            )
            .expect("idempotent retry after archival succeeds");
            assert!(replay.idempotent_replay);
        }

        // 6. Solo dev (`maintainers.toml` absent) with `policy.lock.json` floor=2 -> refused!
        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        controls.quorum_one_way_door = 2;
        let lock = compute_policy_lock(&ws, &controls, &["org:test".into()]).expect("lock");
        let node2 = insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-REJ-SOLO".into(),
                namespace: ws_ns,
                node_type: NodeType::Rule,
                title: "Solo OWD".into(),
                body: "Body".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-20T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2026-11-20T00:00:00Z".into(),
            },
            &ApprovalAttestation::Provisional,
        )
        .expect("insert2");
        request_hitl_mutation(
            &conn,
            "MUT-REJ-SOLO",
            &node2.uid,
            node2.rev_seq,
            HitlAction::PromoteTeachRule,
            "agent",
            "solo",
            "2026-11-20T00:01:00Z",
        )
        .expect("req2");
        let (s_code, s_msg) = execute_reject_with_governance(
            &mut conn,
            &ws,
            "MUT-REJ-SOLO",
            "local_human_tty",
            "nope",
            "tty_pin_verified",
            Some(&lock),
            None,
            &RejectSigningOptions::default(),
            trust_utc,
        )
        .err()
        .expect("solo floor=2 must fail closed");
        assert_eq!(s_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(s_msg.contains("QUORUM_REQUIRED"), "{s_msg}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn df314_15_calibrate_cli_rejects_personal_with_db_or_reset_axioms_as_usage_error() {
        use crate::calibrate::CalibrateOptions;
        use crate::cli::CalibrateArgs;

        let args_db = CalibrateArgs {
            defaults: true,
            personal: true,
            db: Some(PathBuf::from("/tmp/cortex.sqlite")),
            ..CalibrateArgs::default()
        };
        let opts_db = CalibrateOptions {
            personal: true,
            ..CalibrateOptions::default()
        };
        assert_eq!(
            run_calibrate_cli_with_options(args_db, opts_db),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );

        let args_reset = CalibrateArgs {
            defaults: true,
            personal: true,
            reset_axioms: true,
            ..CalibrateArgs::default()
        };
        let opts_reset = CalibrateOptions {
            personal: true,
            reset_axioms: true,
            ..CalibrateOptions::default()
        };
        assert_eq!(
            run_calibrate_cli_with_options(args_reset, opts_reset),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
    }
}
