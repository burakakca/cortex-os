//! Dedicated orchestrator for `cortex adr stamp --staged [--db <PATH> | --no-db]`
//! (`ADR-20261225-3CBE7C`).
//!
//! - Default (`no_db == false`): full human seal against `$CORTEX_HOME/cortex.sqlite` (or explicit
//!   `--db <PATH>`) with DB-before-Markdown commit ordering (`SQLite + ADR_SYNC_* -> snapshot +
//!   daemon WAL notify -> atomic O_NOFOLLOW Markdown write + git add -> ADR_STAMP`).
//! - Explicit `--no-db` (`StatelessZeroDb`): strictly `0` SQLite opens (including `events.sqlite`),
//!   `0` `.git/cortex/` writes, and full policy parity with `verify_local_human_verified_adr`.

#![forbid(unsafe_code)]

use super::adr_cmd::{notify_running_daemon_wal_sync, resolve_audit_events_db_if_available};
use super::adr_review_card::{GovernanceDigestBinding, PreStampStagedEntry};
use super::adr_review_helpers::warn_if_restamped_uids_in_ledger;
use super::adr_stamp_preflight::{
    StampPresealOutcome, preflight_and_lint_staged_adrs, run_stamp_preseal_gate,
};
use super::adr_sync::{AdrSyncOutcome, sync_and_approve_locally_stamped_adr_from_raw};
use super::adr_sync_guard::CollisionVerdict;
use super::common::{
    is_canonical_default_cortex_db, open_local_cli_engine, open_local_cli_engine_in_cortex_home,
    resolve_workspace_namespace, resolve_workspace_or_cwd, try_resolve_cortex_home_dir,
    validate_explicit_sqlite_path,
};
use super::governance::{
    append_governance_audit_entry, ensure_registry_has_active_maintainers,
    resolve_events_db_path_for_conn,
};
use crate::adr::{
    StampBatchWriteError, prepare_stamped_adr_batch_with_sig, stamp_verified_adr_batch_with_sig,
    validate_signing_key_nofollow, write_and_stage_stamped_adr_batch,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::{
    MaintainersRegistry, NodeType, PolicyLockfile, Reversibility, effective_quorum_floor,
    verify_no_symlink_chain_full, verify_policy_lock_nofollow,
};
use serde_json::json;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn exit_for_tamper_str(msg: &str) -> ExitCode {
    if msg.contains("POLICY_TAMPER_DETECTED") {
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    } else {
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
    }
}

fn exit_for_io(err: &io::Error) -> ExitCode {
    if err.kind() == io::ErrorKind::PermissionDenied
        || err.raw_os_error() == Some(libc::ELOOP)
        || err.to_string().contains("POLICY_TAMPER_DETECTED")
    {
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    } else {
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
    }
}

fn validate_regular_db_target_nofollow(path: &Path, label: &str) -> Result<(), String> {
    verify_no_symlink_chain_full(path)?;
    if std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_file()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {label} target `{}` is not a regular file",
            path.display()
        ));
    }
    Ok(())
}

fn format_shell_paths(paths: &[String]) -> String {
    paths
        .iter()
        .map(|p| {
            if p.is_empty()
                || p.bytes().any(|b| {
                    !b.is_ascii_alphanumeric() && !matches!(b, b'/' | b'.' | b'-' | b'_' | b'@')
                })
            {
                format!("'{}'", p.replace('\'', "'\\''"))
            } else {
                p.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn resolve_stamp_target_db(explicit_db: Option<&Path>) -> Result<PathBuf, (ExitCode, String)> {
    match explicit_db {
        Some(p) => {
            validate_explicit_sqlite_path(p, "database")
                .map_err(|m| (exit_for_tamper_str(&m), format!("cortex adr stamp --staged aborted: {m}")))?;
            Ok(p.to_path_buf())
        }
        None => try_resolve_cortex_home_dir()
            .map(|h| h.join("cortex.sqlite"))
            .map_err(|m| (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), format!("cortex adr stamp --staged aborted: {m}"))),
    }
}

pub(super) fn enforce_solo_db_verdict_quorum(
    entries: &[PreStampStagedEntry],
    verdicts: &[CollisionVerdict],
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
) -> Result<(), (ExitCode, String)> {
    if reg_opt.is_some() {
        return Ok(());
    }
    let Some(lock) = policy_lock_opt else {
        return Ok(());
    };
    if effective_quorum_floor(&lock.effective_controls, true) <= 1 {
        return Ok(());
    }
    for (entry, verdict) in entries.iter().zip(verdicts.iter()) {
        let db_high_risk = matches!(
            verdict,
            CollisionVerdict::ExistingHumanVerifiedUnchanged(_)
                | CollisionVerdict::RestampHumanVerified { .. }
        ) || matches!(
            verdict,
            CollisionVerdict::PromoteProvisional(existing)
                if existing.reversibility == Reversibility::OneWayDoor
                    || existing.node_type == NodeType::Axiom
        );
        if db_high_risk {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!(
                    "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum > 1 for existing high-risk ADR `{}` but `_genesis/maintainers.toml` is absent",
                    entry.snapshot.uid
                ),
            ));
        }
    }
    Ok(())
}

fn validate_stamp_policy_prerequisites(
    entries: &[PreStampStagedEntry],
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    no_db: bool,
    now_iso: &str,
) -> Result<(), (ExitCode, String)> {
    let tamper = |m: String| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), m);
    let has_sign_key = sign_key.is_some();
    ensure_registry_has_active_maintainers(reg_opt, now_iso).map_err(tamper)?;
    let signer_trimmed = signer.map(str::trim).filter(|s| !s.is_empty());
    if signer.is_some() && signer_trimmed.is_none() {
        return Err(tamper(
            "POLICY_TAMPER_DETECTED: `--signer` must not be empty or whitespace".to_string(),
        ));
    }

    match reg_opt {
        None => {
            if has_sign_key || signer_trimmed.is_some() {
                return Err(tamper(
                    "POLICY_TAMPER_DETECTED: `--signer`/`--sign-key` cannot be used when `_genesis/maintainers.toml` is absent".to_string(),
                ));
            }
            if let Some(lock) = policy_lock_opt {
                for entry in entries {
                    let floor = effective_quorum_floor(
                        &lock.effective_controls,
                        entry.is_high_risk_frontmatter,
                    );
                    if floor > 1 {
                        return Err(tamper(format!(
                            "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {floor} > 1 for `{}` but `_genesis/maintainers.toml` is absent",
                            entry.snapshot.uid
                        )));
                    }
                }
            }
        }
        Some(reg) => {
            if no_db && (signer_trimmed.is_none() || !has_sign_key) {
                return Err(tamper(
                    "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` is active; `cortex adr stamp --staged --no-db` requires `--signer <ID> --sign-key <PATH>`".to_string(),
                ));
            }
            if signer_trimmed.is_some() != has_sign_key {
                return Err(tamper(
                    "POLICY_TAMPER_DETECTED: `--signer` and `--sign-key` must be supplied together when `_genesis/maintainers.toml` is active".to_string(),
                ));
            }
            if let Some(s_id) = signer_trimmed {
                let Some(maint) = reg.maintainers.iter().find(|m| m.id == s_id) else {
                    return Err(tamper(format!(
                        "POLICY_TAMPER_DETECTED: unknown maintainer `{s_id}` in `_genesis/maintainers.toml`"
                    )));
                };
                if !maint.is_active_at(now_iso) {
                    return Err(tamper(format!(
                        "POLICY_TAMPER_DETECTED: maintainer `{s_id}` is revoked at `{now_iso}`"
                    )));
                }
            }
            if let Some(key_path) = sign_key {
                validate_signing_key_nofollow(key_path).map_err(|e| {
                    (
                        exit_for_io(&e),
                        format!("cortex adr stamp --staged aborted: invalid `--sign-key`: {e}"),
                    )
                })?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_adr_stamp_cli(
    staged: bool,
    signer: Option<String>,
    sign_key: Option<PathBuf>,
    allow_restamp: bool,
    no_db: bool,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
) -> ExitCode {
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex adr stamp")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if !staged {
        eprintln!("cortex adr stamp requires `--staged` (`cortex adr stamp --staged`)");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    // 1. Fail closed (`EXIT 78`) on ANY `policy.lock.json` or `_genesis/maintainers.toml`
    // tamper/parse error BEFORE mutating staged Markdown files or opening SQLite.
    let policy_lock_opt: Option<PolicyLockfile> = match verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let (reg_opt, maint_blake3): (Option<MaintainersRegistry>, Option<[u8; 32]>) =
        match MaintainersRegistry::load_from_workspace_nofollow_with_blake3(&ws) {
            Ok(Some((r, d))) => (Some(r), Some(d)),
            Ok(None) => (None, None),
            Err(e) => {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
    let gov_binding =
        GovernanceDigestBinding::from_loaded(policy_lock_opt.as_ref(), maint_blake3);
    let now_iso = monotonic_iso8601_utc();

    // 2. Preflight & lint staged ADR files with ZERO DB opens or disk writes.
    let preflight_entries = match preflight_and_lint_staged_adrs(
        &ws,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        &now_iso,
    ) {
        Ok(items) => items,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    if let Err((code, msg)) = validate_stamp_policy_prerequisites(
        &preflight_entries,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        signer.as_deref(),
        sign_key.as_deref(),
        no_db,
        &now_iso,
    ) {
        eprintln!("{msg}");
        return code;
    }

    let preseal = match run_stamp_preseal_gate(
        &ws,
        no_db,
        explicit_db.as_deref(),
        preflight_entries,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        &gov_binding,
        signer.as_deref(),
        allow_restamp,
        &now_iso,
    ) {
        Ok(res) => res,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    match preseal {
        StampPresealOutcome::StatelessNoDb(raw_items) => execute_stamp_no_db(
            &ws,
            &raw_items,
            &now_iso,
            signer.as_deref(),
            sign_key.as_deref(),
            allow_restamp,
        ),
        StampPresealOutcome::DbSync {
            verified_channel,
            target_db,
            items,
        } => execute_stamp_db_sync(
            &ws,
            explicit_db,
            &target_db,
            &items,
            &verified_channel,
            &now_iso,
            signer.as_deref(),
            sign_key.as_deref(),
            reg_opt.as_ref(),
            policy_lock_opt.as_ref(),
            allow_restamp,
        ),
    }
}

fn execute_stamp_no_db(
    ws: &Path,
    raw_items: &[crate::adr::StagedAdrRawItem],
    now_iso: &str,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    allow_restamp: bool,
) -> ExitCode {
    let stamped_docs = match stamp_verified_adr_batch_with_sig(ws, raw_items, now_iso, signer, sign_key) {
        Ok(docs) => docs,
        Err(e) => {
            eprintln!("cortex adr stamp --staged --no-db aborted: {e}");
            return exit_for_io(&e);
        }
    };
    if allow_restamp {
        let uids: Vec<String> = stamped_docs.iter().map(|d| d.item.uid.clone()).collect();
        warn_if_restamped_uids_in_ledger(ws, &uids);
    }
    println!(
        "cortex adr stamp --staged --no-db: stamped {} ADR file(s) (SQLite not synced)",
        stamped_docs.len()
    );
    eprintln!(
        "note: --no-db skipped SQLite sync; online cortex serve recall will not see these ADR(s) until synced via `cortex adr stamp --staged` (without --no-db)."
    );
    ExitCode::from(EXIT_OK)
}

#[allow(clippy::too_many_arguments)]
fn execute_stamp_db_sync(
    ws: &Path,
    explicit_db: Option<PathBuf>,
    target_db: &Path,
    items: &[crate::adr::StagedAdrRawItem],
    verified_channel: &str,
    now_iso: &str,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    allow_restamp: bool,
) -> ExitCode {
    // 3. Prepare stamped documents purely in memory (`0` workspace disk writes).
    let prepared = match prepare_stamped_adr_batch_with_sig(items, now_iso, signer, sign_key) {
        Ok(docs) => docs,
        Err(e) => {
            eprintln!("cortex adr stamp --staged aborted: {e}");
            return exit_for_io(&e);
        }
    };

    // 4. Re-verify target DB & preflight `events.sqlite` BEFORE opening SQLite or disk.
    if let Err(msg) = validate_regular_db_target_nofollow(target_db, "database") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let preflight_events_db = resolve_audit_events_db_if_available(Some(target_db));
    if let Some(ref ev) = preflight_events_db
        && let Err(msg) = validate_regular_db_target_nofollow(ev, "audit ledger")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let ws_ns = resolve_workspace_namespace(ws, None);
    let notify_default_daemon = is_canonical_default_cortex_db(target_db);
    let engine = match explicit_db {
        Some(p) => open_local_cli_engine(Some(p)),
        None => open_local_cli_engine_in_cortex_home(target_db.parent(), None, None),
    };
    let engine = match engine {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("cortex adr stamp --staged aborted: {e}");
            return exit_for_tamper_str(&e);
        }
    };

    let audit_events_db = engine
        .cortex_pool()
        .acquire()
        .ok()
        .and_then(|c| resolve_events_db_path_for_conn(&c))
        .or(preflight_events_db);
    if let Some(ref ev) = audit_events_db
        && let Err(msg) = validate_regular_db_target_nofollow(ev, "audit ledger")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    // 5. Commit SQLite sync per file BEFORE mutating staged Markdown on disk.
    let mut outcomes: Vec<(String, AdrSyncOutcome)> = Vec::with_capacity(prepared.len());
    for entry in &prepared {
        let md_full_path = ws.join(&entry.item.relative_path);
        match sync_and_approve_locally_stamped_adr_from_raw(
            &engine,
            &md_full_path,
            &entry.rendered_doc,
            &entry.item.uid,
            &ws_ns,
            now_iso,
            verified_channel,
            reg_opt,
            policy_lock_opt,
            allow_restamp,
        ) {
            Ok(outcome) => outcomes.push((entry.item.uid.clone(), outcome)),
            Err(e) => {
                eprintln!("cortex adr stamp --staged sync failed for {}: {e}", entry.item.uid);
                if !outcomes.is_empty() {
                    if let Err(se) = engine.persist_snapshot() {
                        eprintln!("WARN: failed persisting snapshot.bin after partial sync: {se}");
                    }
                    drop(engine);
                    if notify_default_daemon {
                        notify_running_daemon_wal_sync(ws);
                    }
                    let committed: Vec<&str> = outcomes.iter().map(|(u, _)| u.as_str()).collect();
                    eprintln!(
                        "note: earlier ADR(s) already committed to SQLite ({}) with zero Markdown files written; fix or unstage `{}` and re-run with the original flags to complete disk stamping.",
                        committed.join(", "),
                        entry.item.relative_path
                    );
                }
                return exit_for_tamper_str(&e);
            }
        }
    }

    // 6. Persist snapshot, release SQLite handles, and notify live daemon WAL.
    if let Err(e) = engine.persist_snapshot() {
        eprintln!("WARN: failed persisting snapshot.bin: {e}");
    }
    drop(engine);
    if notify_default_daemon {
        notify_running_daemon_wal_sync(ws);
    }

    // 7. Atomically write all stamped Markdown files, then `git add` all written paths.
    if let Err(err) = write_and_stage_stamped_adr_batch(ws, &prepared) {
        eprintln!("cortex adr stamp --staged aborted: {err}");
        let code = exit_for_io(err.io_error());
        match err {
            StampBatchWriteError::WriteFailed {
                written_paths,
                failed_path,
                ..
            } => {
                if !written_paths.is_empty() {
                    eprintln!(
                        "note: SQLite was updated and earlier file(s) were stamped on disk but not yet staged; run `git add {}`, resolve `{failed_path}`, and re-run with the exact original flags.",
                        format_shell_paths(&written_paths)
                    );
                } else {
                    eprintln!(
                        "note: SQLite was updated before `{failed_path}` could be written; resolve the disk error and re-run with the exact original flags."
                    );
                }
            }
            StampBatchWriteError::GitAddFailed { written_paths, .. } => {
                eprintln!(
                    "note: SQLite is synced and the ADR file(s) are already stamped on disk; run `git add {}` directly (no re-stamp needed).",
                    format_shell_paths(&written_paths)
                );
            }
        }
        return code;
    }

    // 8. Record `ADR_STAMP` audit entries only after disk stamping + staging succeed.
    let actor = if sign_key.is_some() {
        signer
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("local_human_cli")
    } else {
        "local_human_cli"
    };
    for entry in &prepared {
        if let Err(e) = append_governance_audit_entry(
            audit_events_db.as_deref(),
            actor,
            "ADR_STAMP",
            Some(&entry.item.uid),
            &ws_ns,
            json!({
                "relative_path": entry.item.relative_path,
                "body_blake3": entry.item.body_blake3,
                "signed": sign_key.is_some(),
            }),
            now_iso,
        ) {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    }

    if allow_restamp {
        let uids: Vec<String> = prepared.iter().map(|d| d.item.uid.clone()).collect();
        warn_if_restamped_uids_in_ledger(ws, &uids);
    }

    let pending: Vec<&str> = outcomes
        .iter()
        .filter(|(_, o)| *o == AdrSyncOutcome::PendingQuorum)
        .map(|(u, _)| u.as_str())
        .collect();
    let downgraded: Vec<&str> = outcomes
        .iter()
        .filter(|(_, o)| *o == AdrSyncOutcome::DowngradedPendingQuorum)
        .map(|(u, _)| u.as_str())
        .collect();
    println!("cortex adr stamp --staged: stamped {} ADR file(s)", prepared.len());
    if !pending.is_empty() {
        eprintln!(
            "note: staged PROVISIONAL in SQLite awaiting maintainer SSHSIG quorum: {}",
            pending.join(", ")
        );
    }
    if !downgraded.is_empty() {
        eprintln!(
            "note: H8 downgraded to PROVISIONAL in SQLite awaiting maintainer SSHSIG quorum: {}",
            downgraded.join(", ")
        );
    }
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr::StagedAdrRawItem;
    use crate::commands::adr_sync_guard::IncomingAdrSnapshot;
    use cortex_core::{
        EpistemicStatus, NodeRecord, PolicyControls, PolicyTemplateKind, Sensitivity, StageStatus,
        compute_policy_lock,
    };

    fn dummy_entry(uid: &str, high_risk: bool) -> PreStampStagedEntry {
        PreStampStagedEntry {
            raw_item: StagedAdrRawItem {
                relative_path: format!("docs/adr/{uid}.md"),
                raw_md: String::new(),
                raw_blake3: String::new(),
            },
            snapshot: IncomingAdrSnapshot {
                uid: uid.to_string(),
                title: "Test".to_string(),
                parsed_body: "Body".to_string(),
                canonical_body: "Body".to_string(),
                path_globs: Vec::new(),
                risk_tags: Vec::new(),
                amends: Vec::new(),
                assumptions: Vec::new(),
                revisit_if: Vec::new(),
                exclude_path_globs: Vec::new(),
                verified_by: Vec::new(),
                reversibility: Some(if high_risk {
                    Reversibility::OneWayDoor
                } else {
                    Reversibility::TwoWayDoor
                }),
                sensitivity: Some(Sensitivity::Shareable),
            },
            is_high_risk_frontmatter: high_risk,
            sensitivity_was_omitted: false,
            has_steelman_section: true,
            missing_one_way_sections: Vec::new(),
            is_unchanged_team_denied: false,
            has_modified_sealed_error: false,
        }
    }

    fn dummy_node(uid: &str, rev: Reversibility, nt: NodeType) -> NodeRecord {
        NodeRecord {
            rowid_id: 1,
            uid: uid.to_string(),
            namespace: "ws:test".to_string(),
            rev_seq: 1,
            wal_seq: 1,
            node_type: nt,
            title: "Test".to_string(),
            body: "Body".to_string(),
            reversibility: rev,
            epistemic_status: EpistemicStatus::Provisional,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Shareable,
            model_id: String::new(),
            valid_from: "2026-12-25T10:00:00Z".to_string(),
            valid_until: None,
            change_reason: None,
            origin_trace_id: None,
            review_horizon_days: 180,
            created_at: "2026-12-25T10:00:00Z".to_string(),
            updated_at: "2026-12-25T10:00:00Z".to_string(),
        }
    }

    #[test]
    fn stamp_policy_prerequisites_and_db_verdict_quorum_enforce_parity() {
        let now = "2026-12-25T10:00:00Z";
        let tmp = std::env::temp_dir().join(format!("cx-stamp-prereq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let lock = compute_policy_lock(
            &tmp,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .expect("compute balanced lock (quorum_one_way_door = 2)");

        let high = [dummy_entry("ADR-20261225-000011", true)];
        let low = [dummy_entry("ADR-20261225-000012", false)];

        let dummy_key = tmp.join("alice_ed25519");
        std::fs::write(&dummy_key, "mock-key-bytes").unwrap();
        let missing_key = tmp.join("missing_ed25519");
        let sym_key = tmp.join("sym_ed25519");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&dummy_key, &sym_key).unwrap();

        // 1. Solo repo with lock quorum > 1 rejects high-risk ADR (one_way_door or AXIOM) in BOTH modes.
        for no_db in [false, true] {
            let (code, msg) = validate_stamp_policy_prerequisites(
                &high,
                None,
                Some(&lock),
                None,
                None,
                no_db,
                now,
            )
            .expect_err("solo high-risk must fail closed");
            assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            assert!(msg.contains("POLICY_TAMPER_DETECTED"), "{msg}");
        }

        // 2. Solo repo rejects `--sign-key` AND `--signer` (including whitespace) in BOTH modes.
        for no_db in [false, true] {
            for (s, k) in [
                (Some("alice"), Some(dummy_key.as_path())),
                (Some("alice"), None),
                (None, Some(dummy_key.as_path())),
                (Some("   "), None),
            ] {
                let (code, _) =
                    validate_stamp_policy_prerequisites(&low, None, None, s, k, no_db, now)
                        .expect_err("solo signer/sign-key must fail closed");
                assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
        }

        // 3. Team repo enforces active signer, paired `--signer`/`--sign-key`, regular key file, and required key under `--no-db`.
        let reg = MaintainersRegistry::from_toml_str(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice\"\nrole = \"security\"\n\
             pubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly00000000000000000000 alice\"\n\n\
             [[maintainers]]\nid = \"revoked-bob\"\nrole = \"security\"\nrevoked_after = \"2026-01-01T00:00:00Z\"\n\
             pubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly11111111111111111111 bob\"\n",
        )
        .expect("parse registry");
        for bad_team in [
            (None, None, true),                                       // --no-db without key
            (Some("alice"), None, false),                             // --signer without --sign-key
            (None, Some(dummy_key.as_path()), false),                 // --sign-key without --signer
            (Some("ghost"), Some(dummy_key.as_path()), true),         // unknown maintainer
            (Some("revoked-bob"), Some(dummy_key.as_path()), true),   // revoked maintainer
            (Some("revoked-bob"), Some(dummy_key.as_path()), false),
            (Some("alice"), Some(sym_key.as_path()), false),          // symlinked sign-key
        ] {
            let (code, _) = validate_stamp_policy_prerequisites(
                &high,
                Some(&reg),
                None,
                bad_team.0,
                bad_team.1,
                bad_team.2,
                now,
            )
            .expect_err("invalid team signer/key combo must fail closed");
            assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
        let (miss_code, _) = validate_stamp_policy_prerequisites(
            &high,
            Some(&reg),
            None,
            Some("alice"),
            Some(missing_key.as_path()),
            false,
            now,
        )
        .expect_err("missing sign-key must fail pre-TTY");
        assert_eq!(miss_code, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        validate_stamp_policy_prerequisites(
            &high,
            Some(&reg),
            None,
            Some("alice"),
            Some(dummy_key.as_path()),
            true,
            now,
        )
        .expect("team --no-db with active signer+key succeeds");
        validate_stamp_policy_prerequisites(&high, Some(&reg), None, None, None, false, now)
            .expect("team DB sync without signer+key allowed (stages PROVISIONAL or syncs pre-signed)");

        // 4. Solo DB-verdict quorum blocks existing HUMAN_VERIFIED / high-risk PROVISIONAL before PIN.
        let existing_twd = dummy_node("ADR-20261225-000012", Reversibility::TwoWayDoor, NodeType::Decision);
        let existing_axiom = dummy_node("ADR-20261225-000012", Reversibility::TwoWayDoor, NodeType::Axiom);
        enforce_solo_db_verdict_quorum(
            &low,
            &[CollisionVerdict::PromoteProvisional(existing_twd.clone())],
            None,
            Some(&lock),
        )
        .expect("low-risk provisional decision passes");
        for blocking_verdict in [
            CollisionVerdict::ExistingHumanVerifiedUnchanged(existing_twd.clone()),
            CollisionVerdict::RestampHumanVerified {
                existing: existing_twd,
                core_changed: true,
            },
            CollisionVerdict::PromoteProvisional(existing_axiom),
        ] {
            let (code, _) = enforce_solo_db_verdict_quorum(
                &low,
                &[blocking_verdict],
                None,
                Some(&lock),
            )
            .expect_err("existing high-risk DB verdict must fail closed pre-PIN");
            assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }

        // 5. Bare-relative `--db foo.sqlite` resolves sibling `./events.sqlite`; invalid explicit paths yield `None`.
        assert_eq!(
            resolve_audit_events_db_if_available(Some(Path::new("foo.sqlite"))),
            Some(PathBuf::from("./events.sqlite"))
        );
        assert_eq!(
            resolve_audit_events_db_if_available(Some(Path::new("/tmp/x/foo.sqlite"))),
            Some(PathBuf::from("/tmp/x/events.sqlite"))
        );
        for invalid in ["", "/", ".", "..", "a/..", ":memory:"] {
            assert_eq!(
                resolve_audit_events_db_if_available(Some(Path::new(invalid))),
                None,
                "invalid explicit DB path `{invalid}` must yield None, never ambient home"
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn execute_stamp_no_db_and_db_sync_verify_purity_ordering_and_zero_phantom_audit() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let tmp = std::env::temp_dir().join(format!("cx-stamp-exec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        let fresh_home = tmp.join("fresh-home");
        std::fs::create_dir_all(ws.join("docs/adr")).unwrap();
        assert!(Command::new("git").current_dir(&ws).args(["init", "-q", "-b", "main"]).status().unwrap().success());

        let rel = "docs/adr/ADR-20261225-500001.md";
        let abs = ws.join(rel);
        let draft = "---\nuid: ADR-20261225-500001\ntitle: Exec Path Test\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Decision\nVerify DB-before-Markdown.\n";
        std::fs::write(&abs, draft).unwrap();
        assert!(Command::new("git").current_dir(&ws).args(["add", rel]).status().unwrap().success());
        let raw_items = crate::adr::collect_staged_adrs_raw_verified(&ws).unwrap();

        // 1. `execute_stamp_no_db` writes 0 `.git/cortex/` files and stamps cleanly.
        let rc_nodb = execute_stamp_no_db(&ws, &raw_items, "2026-12-25T10:00:00Z", None, None, false);
        assert_eq!(rc_nodb, ExitCode::from(EXIT_OK));
        assert!(!ws.join(".git/cortex").exists(), "--no-db must not create .git/cortex");
        assert!(std::fs::read_to_string(&abs).unwrap().contains("HUMAN_VERIFIED"));

        // Reset file to PROVISIONAL for DB-sync tests.
        std::fs::write(&abs, draft).unwrap();
        assert!(Command::new("git").current_dir(&ws).args(["add", rel]).status().unwrap().success());
        let raw_items = crate::adr::collect_staged_adrs_raw_verified(&ws).unwrap();

        // 2. Symlinked `events.sqlite` aborts `EXIT 78` BEFORE opening DB or mutating disk `.md`.
        std::fs::create_dir_all(&fresh_home).unwrap();
        let target_db = fresh_home.join("cortex.sqlite");
        symlink(tmp.join("evil-events.sqlite"), fresh_home.join("events.sqlite")).unwrap();
        let rc_sym = execute_stamp_db_sync(
            &ws,
            None,
            &target_db,
            &raw_items,
            "tty_pin_verified",
            "2026-12-25T10:01:00Z",
            None,
            None,
            None,
            None,
            false,
        );
        assert_eq!(rc_sym, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(!target_db.exists(), "cortex.sqlite must not be created when events.sqlite is symlinked");
        assert_eq!(std::fs::read_to_string(&abs).unwrap(), draft);
        std::fs::remove_file(fresh_home.join("events.sqlite")).unwrap();

        // 3. `git add` failure (`.git/index.lock`) leaves 0 phantom `ADR_STAMP` audit records while SQLite synced.
        std::fs::write(ws.join(".git/index.lock"), b"lock").unwrap();
        let rc_lock = execute_stamp_db_sync(
            &ws,
            None,
            &target_db,
            &raw_items,
            "tty_pin_verified",
            "2026-12-25T10:02:00Z",
            None,
            None,
            None,
            None,
            false,
        );
        assert_eq!(rc_lock, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        {
            let ledger = cortex_core::AuditLedgerStore::open_readonly(&fresh_home.join("events.sqlite")).unwrap();
            let actions: Vec<String> = ledger.list_entries(20).unwrap().into_iter().map(|e| e.action).collect();
            assert!(actions.contains(&"ADR_SYNC_PROMOTE".to_string()), "actions={actions:?}");
            assert!(!actions.contains(&"ADR_STAMP".to_string()), "no phantom ADR_STAMP on git add error: {actions:?}");
        }
        std::fs::remove_file(ws.join(".git/index.lock")).unwrap();

        // 4. Clean default DB sync (fresh home) commits SQLite + snapshot.bin + stamped `.md` + verified `ADR_STAMP`.
        let clean_home = tmp.join("clean-home");
        let clean_db = clean_home.join("cortex.sqlite");
        std::fs::write(&abs, draft).unwrap();
        assert!(Command::new("git").current_dir(&ws).args(["add", rel]).status().unwrap().success());
        let raw_items = crate::adr::collect_staged_adrs_raw_verified(&ws).unwrap();
        let rc_ok = execute_stamp_db_sync(
            &ws,
            None,
            &clean_db,
            &raw_items,
            "tty_pin_verified",
            "2026-12-25T10:03:00Z",
            None,
            None,
            None,
            None,
            false,
        );
        assert_eq!(rc_ok, ExitCode::from(EXIT_OK));
        assert!(clean_db.is_file());
        assert!(clean_home.join("snapshot.bin").is_file());
        assert!(std::fs::read_to_string(&abs).unwrap().contains("HUMAN_VERIFIED"));
        {
            let ledger = cortex_core::AuditLedgerStore::open_readonly(&clean_home.join("events.sqlite")).unwrap();
            assert!(ledger.verify_chain().unwrap().ok);
            let actions: Vec<String> = ledger.list_entries(20).unwrap().into_iter().map(|e| e.action).collect();
            assert!(actions.contains(&"ADR_SYNC_PROMOTE".to_string()), "actions={actions:?}");
            assert!(actions.contains(&"ADR_STAMP".to_string()), "actions={actions:?}");
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
