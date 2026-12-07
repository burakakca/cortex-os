//! Standing grant Ed25519 SSHSIG verification and `cortex grant review` CLI handler (`TM-24`).

#![forbid(unsafe_code)]

use super::{
    confirm_grant_on_dev_tty, generate_audit_entry_id, map_events_store_cli_err,
    open_events_store_for_cli, resolve_grant_cli_context,
};
use crate::commands::common::{read_nofollow_utf8_with_tamper_code, resolve_home_dir_opt};
use crate::commands::governance::ensure_registry_has_active_maintainers;
use crate::exit_codes::CanonicalExitCode;
use crate::grants::classify::classify_target_for_workspace_with_policy_for_op;
use crate::grants::consume::{canonical_workspace_root_str, collect_home_roots};
use crate::grants::store::{
    acquire_grants_lock, load_or_create_grants_key, load_verified_workspace_grants,
    save_verified_workspace_grants_locked,
};
use cortex_core::fs_safe::{open_read_nofollow, write_atomic_nofollow_0600};
use cortex_core::grants::{
    ActiveGrant, GrantCapability, GrantDuration, GrantStatus, GrantTarget, GrantTier,
    OperationKind, STANDING_REVIEW_MAX_DAYS, STANDING_REVIEW_MIN_DAYS, format_unix_to_rfc3339_utc,
    validate_canonical_target_scope, validate_grant_invariants,
};
use cortex_core::maintainers::{
    MaintainerEntry, MaintainersRegistry, create_private_sshsig_tmp_dir,
    parse_canonical_ssh_pubkey, trusted_ssh_keygen_command,
};
use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const SSH_KEYGEN_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

fn wait_ssh_keygen_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> std::io::Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("ssh-keygen exceeded {}s timeout", timeout.as_secs()),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Domain-separated SSHSIG namespace for `--permanent` standing grant approval and renewal (`TM-24`).
pub const CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE: &str = "cortex-grant-standing-v1";

pub(super) struct ReviewGrantOptions<'a> {
    pub(super) grant_id: &'a str,
    pub(super) review_days: Option<u16>,
    pub(super) signer: Option<&'a str>,
    pub(super) sign_key: Option<&'a Path>,
    pub(super) sig: Option<&'a str>,
    pub(super) workspace_opt: Option<PathBuf>,
    pub(super) json_out: bool,
}

struct ScopedGrantVerifyDir(PathBuf);

impl Drop for ScopedGrantVerifyDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Canonical domain-separated signing payload for `--permanent` standing grant approval and renewal.
pub fn canonical_standing_grant_payload(
    action: &str,
    workspace_ns: &str,
    capability: GrantCapability,
    target_summary: &str,
    review_horizon_days: u16,
) -> String {
    format!(
        "{CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE}\n{action}\n{workspace_ns}\n{}\n{target_summary}\n{review_horizon_days}",
        capability.as_str()
    )
}

/// Sign a standing-grant payload with an Ed25519/ECDSA SSH private key via verified root-owned `ssh-keygen`.
pub fn sign_standing_grant_ssh_keygen(
    privkey_path: &Path,
    payload: &str,
) -> Result<String, (CanonicalExitCode, String)> {
    let usage = |m: String| (CanonicalExitCode::ShallowRepoOrUsage, m);
    let tamper = |m: String| (CanonicalExitCode::PolicyTamperDetected, m);
    let meta = fs::symlink_metadata(privkey_path).map_err(|e| {
        usage(format!(
            "cannot inspect signing key `{}`: {e}",
            privkey_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink/non-regular signing key `{}`",
            privkey_path.display()
        )));
    }
    let _f = open_read_nofollow(privkey_path).map_err(|e| {
        tamper(format!(
            "POLICY_TAMPER_DETECTED: failed opening `{}`: {e}",
            privkey_path.display()
        ))
    })?;

    let mut keygen = trusted_ssh_keygen_command().map_err(|e| {
        tamper(format!(
            "POLICY_TAMPER_DETECTED: no trusted system `ssh-keygen`: {e}"
        ))
    })?;
    let mut child = keygen
        .args(["-Y", "sign", "-q", "-f"])
        .arg(privkey_path)
        .args(["-n", CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| usage(format!("failed spawning `ssh-keygen`: {e}")))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(payload.as_bytes());
    }
    let status = wait_ssh_keygen_with_timeout(&mut child, SSH_KEYGEN_VERIFY_TIMEOUT)
        .map_err(|e| usage(format!("`ssh-keygen -Y sign` failed: {e}")))?;
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    if !status.success() {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: `ssh-keygen -Y sign` failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        )));
    }
    String::from_utf8(stdout)
        .map(|s| s.trim().to_string())
        .map_err(|e| tamper(format!("invalid UTF-8 signature output: {e}")))
}

fn verify_standing_grant_sshsig_against_registry(
    registry: &MaintainersRegistry,
    payload: &str,
    raw_sig: &str,
    signer_hint: Option<&str>,
    now_iso: &str,
) -> Option<String> {
    let trimmed = raw_sig.trim();
    let (embedded_id, raw_pem) = if let Some(rest) = trimmed.strip_prefix("sshsig:") {
        let (id_part, pem_part) = rest.split_once(':')?;
        (Some(id_part.trim()), pem_part.trim())
    } else {
        (None, trimmed)
    };
    let normalized_pem = raw_pem.replace("\\n", "\n");
    if !normalized_pem.contains("-----BEGIN SSH SIGNATURE-----") {
        return None;
    }

    let hint = signer_hint.map(str::trim).filter(|s| !s.is_empty());
    if let (Some(emb), Some(h)) = (embedded_id, hint)
        && emb != h
    {
        return None;
    }
    let effective_hint = embedded_id.or(hint);

    let candidates: Vec<(&MaintainerEntry, &str, &str)> = registry
        .maintainers
        .iter()
        .filter_map(|m| {
            if !m.is_active_at(now_iso) || effective_hint.is_some_and(|h| m.id != h) {
                return None;
            }
            let (kt, kb) = parse_canonical_ssh_pubkey(&m.pubkey)?;
            Some((m, kt, kb))
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }

    let tmp_dir = create_private_sshsig_tmp_dir("cx_grant_sig").ok()?;
    let _guard = ScopedGrantVerifyDir(tmp_dir.clone());

    let allowed_path = tmp_dir.join("allowed_signers");
    let sig_path = tmp_dir.join("standing_grant.sig");
    let mut allowed_body = String::new();
    for (m, kt, kb) in &candidates {
        allowed_body.push_str(&format!(
            "{} namespaces=\"{CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE}\" {kt} {kb}\n",
            m.id
        ));
    }
    write_atomic_nofollow_0600(&allowed_path, allowed_body.as_bytes()).ok()?;
    write_atomic_nofollow_0600(&sig_path, format!("{normalized_pem}\n").as_bytes()).ok()?;

    for (m, _, _) in candidates {
        let Ok(mut keygen) = trusted_ssh_keygen_command() else {
            return None;
        };
        let Ok(mut child) = keygen
            .args(["-Y", "verify", "-f"])
            .arg(&allowed_path)
            .args([
                "-I",
                &m.id,
                "-n",
                CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE,
                "-s",
            ])
            .arg(&sig_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return None;
        };
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(payload.as_bytes());
        }
        if wait_ssh_keygen_with_timeout(&mut child, SSH_KEYGEN_VERIFY_TIMEOUT)
            .map(|st| st.success())
            .unwrap_or(false)
        {
            return Some(m.id.clone());
        }
    }
    None
}

/// Enforce Ed25519 SSHSIG verification for `--permanent` standing grants whenever
/// `_genesis/maintainers.toml` is active in `workspace` (`TM-24`).
///
/// - If `_genesis/maintainers.toml` is absent -> returns `Ok(None)` (unless a stray signature was passed).
/// - If `_genesis/maintainers.toml` is tampered/symlinked/malformed or has 0 active maintainers -> fails closed (`EXIT 78`).
/// - If `_genesis/maintainers.toml` is active -> requires valid Ed25519 SSHSIG via `--sign-key` or `--sig`
///   and returns `Ok(Some(verified_maintainer_id))`.
pub fn verify_standing_grant_sshsig_for_workspace(
    workspace: &Path,
    payload: &str,
    signer_hint: Option<&str>,
    sign_key: Option<&Path>,
    sig: Option<&str>,
    now_iso: &str,
) -> Result<Option<String>, (CanonicalExitCode, String)> {
    let registry_opt =
        MaintainersRegistry::load_from_workspace_nofollow(workspace).map_err(|e| {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: failed reading `_genesis/maintainers.toml`: {e}"),
            )
        })?;

    if let Err(msg) = ensure_registry_has_active_maintainers(registry_opt.as_ref(), now_iso) {
        return Err((CanonicalExitCode::PolicyTamperDetected, msg));
    }

    if sig.is_some() && sign_key.is_some() {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "pass either `--sig` or `--sign-key`, not both".to_string(),
        ));
    }

    let raw_sig_opt = if let Some(key_path) = sign_key {
        Some(sign_standing_grant_ssh_keygen(key_path, payload)?)
    } else if let Some(raw) = sig.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.contains("-----BEGIN SSH SIGNATURE-----") || raw.starts_with("sshsig:") {
            Some(raw.to_string())
        } else {
            let text = read_nofollow_utf8_with_tamper_code(Path::new(raw), 64 * 1024)
                .map_err(|(_, msg)| (CanonicalExitCode::PolicyTamperDetected, msg))?;
            Some(text)
        }
    } else {
        None
    };

    match (registry_opt, raw_sig_opt) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED: standing grant signature supplied without `_genesis/maintainers.toml`"
                .to_string(),
        )),
        (Some(_), None) => Err((
            CanonicalExitCode::PolicyTamperDetected,
            "UNAUTHORIZED_REVIEWER: `_genesis/maintainers.toml` is active; `--permanent` standing grants require Ed25519 SSHSIG (`--sign-key <PATH>` or `--sig <SIG>`)"
                .to_string(),
        )),
        (Some(ref reg), Some(ref raw_sig)) => {
            let Some(verified_id) = verify_standing_grant_sshsig_against_registry(
                reg,
                payload,
                raw_sig,
                signer_hint,
                now_iso,
            ) else {
                return Err((
                    CanonicalExitCode::PolicyTamperDetected,
                    "POLICY_TAMPER_DETECTED: standing grant Ed25519 SSHSIG verification failed (invalid signature, signer mismatch, or revoked maintainer key)"
                        .to_string(),
                ));
            };
            Ok(Some(verified_id))
        }
    }
}

/// Renew an active or overdue `Standing` (`--permanent`) grant, updating `last_confirmed_at` /
/// `next_review_at` / `review_horizon_days`, recomputing MAC & `epoch.lock`, upserting into
/// `events.sqlite::access_grants`, and logging `GRANT_REVIEWED` to `audit_ledger` (`TM-24`).
#[allow(clippy::too_many_arguments)]
pub fn review_standing_grant_in_store(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_ns: &str,
    grant_id: &str,
    new_review_days: Option<u16>,
    reviewed_by: &str,
    now_unix: u64,
) -> Result<ActiveGrant, (CanonicalExitCode, String)> {
    let ev_store_opt = open_events_store_for_cli(
        events_db_opt,
        "failed opening grant audit ledger before review",
    )?;
    let _lock = acquire_grants_lock(grants_dir)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
    let key = load_or_create_grants_key(grants_dir)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
    let Some(mut snap) = load_verified_workspace_grants(grants_dir, workspace_ns)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?
    else {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("grant `{grant_id}` not found for workspace `{workspace_ns}`"),
        ));
    };

    let now_iso = format_unix_to_rfc3339_utc(now_unix);
    let mut updated_idx: Option<usize> = None;
    for (idx, g) in snap.grants.iter_mut().enumerate() {
        if !g.grant_id.eq_ignore_ascii_case(grant_id.trim()) {
            continue;
        }
        if g.status != GrantStatus::Active {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!(
                    "grant `{}` is not active (status={})",
                    g.grant_id,
                    g.status.as_str()
                ),
            ));
        }
        let GrantDuration::Standing {
            review_horizon_days,
            next_review_at,
            last_confirmed_at,
        } = &mut g.duration
        else {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!(
                    "grant `{}` is not a `--permanent` standing grant (mode={})",
                    g.grant_id,
                    g.duration.mode_str()
                ),
            ));
        };
        let horizon = new_review_days.unwrap_or(*review_horizon_days);
        if !(STANDING_REVIEW_MIN_DAYS..=STANDING_REVIEW_MAX_DAYS).contains(&horizon) {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!(
                    "--review-days must be within {STANDING_REVIEW_MIN_DAYS}..={STANDING_REVIEW_MAX_DAYS}, got {horizon}"
                ),
            ));
        }
        *review_horizon_days = horizon;
        *last_confirmed_at = now_iso.clone();
        *next_review_at =
            format_unix_to_rfc3339_utc(now_unix.saturating_add(u64::from(horizon) * 86_400));
        g.approved_by = reviewed_by.to_string();
        validate_grant_invariants(g).map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e))?;
        updated_idx = Some(idx);
        break;
    }

    let Some(idx) = updated_idx else {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("grant `{grant_id}` not found for workspace `{workspace_ns}`"),
        ));
    };

    snap.updated_at = now_iso.clone();
    save_verified_workspace_grants_locked(grants_dir, &key, &mut snap)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;

    let updated = snap.grants[idx].clone();
    if let Some(ev_store) = ev_store_opt {
        ev_store.upsert_access_grant(&updated).map_err(|e| {
            map_events_store_cli_err(
                "failed updating reviewed standing grant in events.sqlite",
                e,
            )
        })?;
        let (horizon_days, next_review_iso) = match &updated.duration {
            GrantDuration::Standing {
                review_horizon_days,
                next_review_at,
                ..
            } => (*review_horizon_days, next_review_at.as_str()),
            _ => (0, ""),
        };
        let detail = json!({
            "grant_id": updated.grant_id,
            "tier": updated.tier.as_str(),
            "capability": updated.capability.as_str(),
            "target": updated.target.display_summary(),
            "review_horizon_days": horizon_days,
            "next_review_at": next_review_iso,
            "reviewed_by": reviewed_by,
        })
        .to_string();
        ev_store
            .record_grant_audit_entry(
                &generate_audit_entry_id("AUD-REVW"),
                reviewed_by,
                "GRANT_REVIEWED",
                Some(&updated.grant_id),
                workspace_ns,
                &detail,
                &now_iso,
            )
            .map_err(|e| {
                map_events_store_cli_err("failed persisting `GRANT_REVIEWED` audit ledger entry", e)
            })?;
    }

    Ok(updated)
}

pub(super) fn run_grant_review(opts: ReviewGrantOptions<'_>) -> ExitCode {
    let ctx = match resolve_grant_cli_context("cortex grant review", opts.workspace_opt, true, true)
    {
        Ok(c) => c,
        Err(code) => return code,
    };

    let existing = match load_verified_workspace_grants(&ctx.grants_dir, &ctx.ws_ns) {
        Ok(Some(snap)) => snap
            .grants
            .into_iter()
            .find(|g| g.grant_id.eq_ignore_ascii_case(opts.grant_id.trim())),
        Ok(None) => None,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let Some(existing) = existing else {
        eprintln!(
            "grant `{}` not found for workspace `{}`",
            opts.grant_id, ctx.ws_ns
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };
    if existing.status != GrantStatus::Active {
        eprintln!(
            "grant `{}` is not active (status={})",
            existing.grant_id,
            existing.status.as_str()
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let GrantDuration::Standing {
        review_horizon_days: current_horizon,
        ..
    } = existing.duration
    else {
        eprintln!(
            "grant `{}` is not a `--permanent` standing grant (mode={})",
            existing.grant_id,
            existing.duration.mode_str()
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };

    let effective_horizon = opts.review_days.unwrap_or(current_horizon);
    if !(STANDING_REVIEW_MIN_DAYS..=STANDING_REVIEW_MAX_DAYS).contains(&effective_horizon) {
        eprintln!(
            "--review-days must be within {STANDING_REVIEW_MIN_DAYS}..={STANDING_REVIEW_MAX_DAYS}, got {effective_horizon}"
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    // Re-classify path target at review time so a newly-Tier-1/Tier-0/symlinked path can never be renewed.
    if let GrantTarget::Path {
        ref canonical_path,
        recursive,
        ..
    } = existing.target
    {
        let home_opt = resolve_home_dir_opt();
        let cortex_home_opt = ctx.grants_dir.parent();
        let policy = match cortex_core::policy_ratchet::load_verified_repo_path_policy_fast(&ctx.ws)
        {
            Ok(p) => p,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        let classified = match classify_target_for_workspace_with_policy_for_op(
            canonical_path,
            &ctx.ws,
            home_opt.as_deref(),
            cortex_home_opt,
            &policy,
            OperationKind::from_capability(existing.capability),
        ) {
            Ok(c) => c,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        if classified.saw_symlink || classified.tier != GrantTier::Tier2Grantable {
            eprintln!(
                "{}: standing grant target `{}` can no longer be renewed (tier={}, symlink={})",
                classified.tier.denial_code(),
                classified.canonical_path,
                classified.tier.as_str(),
                classified.saw_symlink
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        let ws_canon = canonical_workspace_root_str(&ctx.ws);
        let home_roots = collect_home_roots(home_opt.as_deref());
        if let Err(msg) = validate_canonical_target_scope(
            classified.tier,
            &classified.canonical_path,
            recursive,
            &ws_canon,
            &home_roots,
        ) {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    }

    let target_disp = existing.target.display_summary();
    let now_iso = format_unix_to_rfc3339_utc(ctx.now_unix);
    let payload = canonical_standing_grant_payload(
        "review",
        &ctx.ws_ns,
        existing.capability,
        &target_disp,
        effective_horizon,
    );
    let sshsig_maintainer = match verify_standing_grant_sshsig_for_workspace(
        &ctx.ws,
        &payload,
        opts.signer,
        opts.sign_key,
        opts.sig,
        &now_iso,
    ) {
        Ok(id) => id,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };

    let renewed_duration = GrantDuration::Standing {
        review_horizon_days: effective_horizon,
        next_review_at: format_unix_to_rfc3339_utc(
            ctx.now_unix
                .saturating_add(u64::from(effective_horizon) * 86_400),
        ),
        last_confirmed_at: now_iso,
    };
    let tty_channel = match confirm_grant_on_dev_tty(
        "cortex grant review",
        existing.tier,
        existing.capability,
        &target_disp,
        &renewed_duration,
        &existing.reason,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let reviewed_by = match sshsig_maintainer {
        Some(mid) => format!("maintainer_sshsig:{mid}"),
        None => tty_channel,
    };

    match review_standing_grant_in_store(
        &ctx.grants_dir,
        ctx.events_db.as_deref(),
        &ctx.ws_ns,
        &existing.grant_id,
        Some(effective_horizon),
        &reviewed_by,
        ctx.now_unix,
    ) {
        Ok(grant) => {
            if opts.json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&grant).unwrap_or_default()
                );
            } else {
                let next_review = match &grant.duration {
                    GrantDuration::Standing { next_review_at, .. } => next_review_at.as_str(),
                    _ => "unknown",
                };
                println!(
                    "Reviewed standing grant {} (tier={}, cap={}, target={}, review_days={}, next_review={})",
                    grant.grant_id,
                    grant.tier.as_str(),
                    grant.capability.as_str(),
                    grant.target.display_summary(),
                    effective_horizon,
                    next_review
                );
            }
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
