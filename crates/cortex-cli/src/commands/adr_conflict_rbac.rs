//! Dual-endpoint `ADR-0004` RBAC, veto verification, and SQLite sidecar safety helpers for
//! `cortex adr conflict` (`ADR-20261223-63CB25`).

#![forbid(unsafe_code)]

use crate::commands::adr_cmd::{
    build_single_node_supersede_scope, query_verified_vetoers_for_nodes,
};
use crate::commands::adr_review_helpers::BackingAdrRecord;
use crate::exit_codes::CanonicalExitCode;
use cortex_core::conflicts_ops::{NodeLookupCiResult, resolve_node_ci_or_bola};
use cortex_core::{
    MaintainersRegistry, NodeRecord, PolicyLockfile, Sensitivity, effective_quorum_floor,
    sign_adr_ssh_keygen, verify_adr_signature,
};
use rusqlite::Connection;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn hash_length_prefixed_conflict_preimage(
    mode: &str,
    namespace: &str,
    canon_src: &str,
    canon_dst: &str,
    reason: &str,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-adr-conflict-v1");
    for part in [mode, namespace, canon_src, canon_dst, reason] {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

pub(super) fn check_sqlite_sidecars_not_symlinks(db_path: &Path) -> Result<(), String> {
    let base = db_path.as_os_str().to_os_string();
    for suffix in ["-wal", "-shm"] {
        let mut s = base.clone();
        s.push(suffix);
        let sidecar = PathBuf::from(s);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: SQLite sidecar `{}` is a symlink",
                    sidecar.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: failed inspecting SQLite sidecar `{}`: {e}",
                    sidecar.display()
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn lookup_endpoint_checked(
    conn: &Connection,
    ws_ns: &str,
    raw_uid: &str,
) -> Result<Option<NodeRecord>, (CanonicalExitCode, String)> {
    match resolve_node_ci_or_bola(conn, ws_ns, raw_uid) {
        Ok(NodeLookupCiResult::Found(n)) => Ok(Some(*n)),
        Ok(NodeLookupCiResult::NotFound) => Ok(None),
        Ok(NodeLookupCiResult::AmbiguousCaseVariants(vs)) => Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!(
                "cortex adr conflict: ambiguous case-variant UIDs in namespace `{ws_ns}`: {}",
                vs.join(", ")
            ),
        )),
        Ok(NodeLookupCiResult::ForeignNamespaceBola(ns_list)) => Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "NAMESPACE_BOLA_DENIED: UID `{raw_uid}` belongs to foreign namespace(s) {} (bound to `{ws_ns}`)",
                ns_list.join(", ")
            ),
        )),
        Err(e) => Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("cortex adr conflict: failed resolving `{raw_uid}`: {e}"),
        )),
    }
}

fn collect_node_vetoers(
    conn: &Connection,
    ws_ns: &str,
    uid: &str,
    backing_opt: Option<&BackingAdrRecord>,
) -> Vec<String> {
    let mut set: BTreeSet<String> = query_verified_vetoers_for_nodes(conn, ws_ns, &[uid])
        .into_iter()
        .collect();
    if let Some(b) = backing_opt {
        for v in &b.git_vetoers {
            set.insert(v.clone());
        }
    }
    set.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn enforce_dual_endpoint_rbac(
    conn: &Connection,
    ws_ns: &str,
    mode: &str,
    node_a_opt: Option<&NodeRecord>,
    node_b_opt: Option<&NodeRecord>,
    backing_a_opt: Option<&BackingAdrRecord>,
    backing_b_opt: Option<&BackingAdrRecord>,
    canon_src: &str,
    canon_dst: &str,
    reason: &str,
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    now_iso: &str,
) -> Result<Option<String>, (CanonicalExitCode, String)> {
    let build_scope = |node_opt: Option<&NodeRecord>, backing_opt: Option<&BackingAdrRecord>| {
        let md_globs = backing_opt.map(|b| b.path_globs.as_slice()).unwrap_or(&[]);
        let md_tags = backing_opt.map(|b| b.risk_tags.as_slice()).unwrap_or(&[]);
        let md_hr = backing_opt.is_some_and(|b| b.is_high_risk);
        let md_const = backing_opt.is_some_and(|b| b.is_constitutional);
        if let Some(node) = node_opt {
            build_single_node_supersede_scope(node, md_globs, md_tags, md_hr, md_const)
        } else {
            let synthetic = NodeRecord {
                rowid_id: 0,
                uid: canon_src.to_string(),
                namespace: ws_ns.to_string(),
                node_type: cortex_core::NodeType::Decision,
                title: String::new(),
                body: String::new(),
                reversibility: cortex_core::Reversibility::OneWayDoor,
                epistemic_status: cortex_core::EpistemicStatus::HumanVerified,
                stage_status: cortex_core::StageStatus::Deprecated,
                sensitivity: Sensitivity::LocalOnly,
                model_id: String::new(),
                rev_seq: 1,
                wal_seq: 0,
                valid_from: now_iso.to_string(),
                valid_until: None,
                origin_trace_id: None,
                review_horizon_days: 180,
                change_reason: None,
                created_at: now_iso.to_string(),
                updated_at: now_iso.to_string(),
            };
            build_single_node_supersede_scope(&synthetic, md_globs, md_tags, true, md_const)
        }
    };

    let scope_a = build_scope(node_a_opt, backing_a_opt);
    let scope_b = build_scope(node_b_opt, backing_b_opt);
    let floor_a = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, scope_a.is_high_risk))
        .unwrap_or(1);
    let floor_b = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, scope_b.is_high_risk))
        .unwrap_or(1);

    let Some(reg) = reg_opt else {
        let required_floor = floor_a.max(floor_b);
        if required_floor > 1 {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {required_floor} > 1 but `_genesis/maintainers.toml` is absent"
                ),
            ));
        }
        return Ok(None);
    };

    let (Some(s_id), Some(key_path)) = (
        signer.map(str::trim).filter(|s| !s.is_empty()),
        sign_key,
    ) else {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` requires `--signer <HANDLE> --sign-key <SSH_KEY>` for `cortex adr conflict`".to_string(),
        ));
    };

    let digest =
        hash_length_prefixed_conflict_preimage(mode, ws_ns, canon_src, canon_dst, reason);
    let sig = sign_adr_ssh_keygen(key_path, canon_src, &digest).map_err(|e| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: cortex adr conflict signing failed: {e}"),
        )
    })?;
    let Some(verified_id) =
        verify_adr_signature(reg, canon_src, &digest, &sig, Some(s_id), now_iso)
    else {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: SSHSIG verification failed for signer `{s_id}` under `cortex-adr-v1`"
            ),
        ));
    };

    // Enforce per-node `db_vetoers ∪ md_vetoers` strictly on `--declare`; pass `&[]` on `--resolve`
    // so vetoed ADRs never deadlock conflict resolution (`ADR-20261223-63CB25`).
    let vetoers_a = if mode == "declare" {
        collect_node_vetoers(
            conn,
            ws_ns,
            node_a_opt.map(|n| n.uid.as_str()).unwrap_or(canon_src),
            backing_a_opt,
        )
    } else {
        Vec::new()
    };
    let vetoers_b = if mode == "declare" {
        collect_node_vetoers(
            conn,
            ws_ns,
            node_b_opt.map(|n| n.uid.as_str()).unwrap_or(canon_dst),
            backing_b_opt,
        )
    } else {
        Vec::new()
    };

    for (label, scope, lock_floor, vetoers) in [
        (canon_src, &scope_a, floor_a, &vetoers_a),
        (canon_dst, &scope_b, floor_b, &vetoers_b),
    ] {
        let target = scope.as_target();
        let verdict = reg.evaluate_decision_signatures(
            &target,
            lock_floor,
            now_iso,
            std::slice::from_ref(&verified_id),
            vetoers,
        );
        if verdict.is_vetoed() {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: endpoint `{label}` is vetoed ({})",
                    verdict.reason().unwrap_or("ADR vetoed by maintainer")
                ),
            ));
        }
        if !verdict.is_approved() {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: signer `{verified_id}` does not satisfy domain scope, required roles, or quorum floor on `{label}` (for quorum > 1 team disputes, use `cortex adr review --contest` / `--co-sign`)"
                ),
            ));
        }
    }
    Ok(Some(verified_id))
}

/// Re-evaluate DB + Git vetoers inside the `BEGIN IMMEDIATE` write transaction on `--declare`
/// so a concurrent `hitl_approvals` veto committed while `ssh-keygen` ran cannot be bypassed.
#[allow(clippy::too_many_arguments)]
pub(super) fn check_in_tx_declare_veto(
    tx: &Connection,
    ws_ns: &str,
    canon_src: &str,
    canon_dst: &str,
    src_node: &NodeRecord,
    dst_node: &NodeRecord,
    backing_src: Option<&BackingAdrRecord>,
    backing_dst: Option<&BackingAdrRecord>,
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    verified_id: &str,
    now_iso: &str,
) -> Result<(), (CanonicalExitCode, String)> {
    for (label, node, backing) in [
        (canon_src, src_node, backing_src),
        (canon_dst, dst_node, backing_dst),
    ] {
        let md_globs = backing.map(|b| b.path_globs.as_slice()).unwrap_or(&[]);
        let md_tags = backing.map(|b| b.risk_tags.as_slice()).unwrap_or(&[]);
        let scope = build_single_node_supersede_scope(
            node,
            md_globs,
            md_tags,
            backing.is_some_and(|b| b.is_high_risk),
            backing.is_some_and(|b| b.is_constitutional),
        );
        let floor = policy_lock_opt
            .map(|l| effective_quorum_floor(&l.effective_controls, scope.is_high_risk))
            .unwrap_or(1);
        let vetoers = collect_node_vetoers(tx, ws_ns, &node.uid, backing);
        let verdict = reg.evaluate_decision_signatures(
            &scope.as_target(),
            floor,
            now_iso,
            std::slice::from_ref(&verified_id.to_string()),
            &vetoers,
        );
        if verdict.is_vetoed() {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: endpoint `{label}` was concurrently vetoed ({})",
                    verdict.reason().unwrap_or("ADR vetoed by maintainer")
                ),
            ));
        }
    }
    Ok(())
}
