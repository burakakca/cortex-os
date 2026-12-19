//! Atomic transactional `cortex approve` handler enforcing fail-closed `_genesis/maintainers.toml`
//! M-of-N quorum (`#3`), Ed25519 SSHSIG reviewer authentication (`#4`), fail-closed `local_only`
//! default sensitivity (`#40`), and `BEGIN IMMEDIATE` state transitions (`#41`).

#![forbid(unsafe_code)]

use super::advisory::maybe_emit_local_only_cloud_advisory;
use super::approve_tx::{
    compute_review_binding_hash, execute_approve_tx, ApproveTxOutcome, ApproveTxParams,
};
use super::sig_verify::{
    canonical_hitl_approve_payload, resolve_sig_material, verify_hitl_approval_sshsig,
    OwnedDecisionScopeTarget, MAINTAINER_SSHSIG_CHANNEL,
};
use super::{
    append_governance_audit_entry, ensure_registry_has_active_maintainers,
    resolve_events_db_path_for_conn,
};
use crate::cli::ApproveArgs;
use crate::commands::common::{
    compute_workspace_namespace_readonly, open_local_cli_engine, resolve_cortex_db_path_no_create,
    resolve_workspace_or_cwd,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::is_namespace_within_boundary;
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::HumanTty;
use crate::tui::{escape_for_terminal_review, sanitize_terminal_text};
use cortex_core::db::apply_promotion_outcome_to_rcu;
use cortex_core::db::nodes::{get_hitl_mutation_row, get_node_by_namespace_and_uid};
use cortex_core::db::SqlitePool;
use cortex_core::util::truncate_utf8_word_boundary;
use cortex_core::{MaintainersRegistry, Sensitivity};
use serde::Deserialize;
use serde_json::json;
use std::fs;
use std::io::ErrorKind;
use std::process::ExitCode;

const CANONICAL_LOCAL_TTY_REVIEWER: &str = "local_human_tty";

const RELATED_CANDIDATES_MAX: usize = 8;
const RELATED_KIND_MAX_CHARS: usize = 40;
const RELATED_TITLE_MAX_CHARS: usize = 160;
const RELATED_RAW_FALLBACK_MAX_CHARS: usize = 300;

#[derive(Deserialize)]
struct DisplayRelatedEntry {
    uid: String,
    title: String,
    cosine: f32,
    #[serde(default)]
    kind: Option<String>,
}

fn escape_review_truncated(raw: &str, max_chars: usize) -> (String, usize) {
    let (escaped, count) = escape_for_terminal_review(raw);
    (truncate_utf8_word_boundary(&escaped, max_chars), count)
}

fn format_approve_supersedes_context_counted(
    supersedes_uid: Option<&str>,
    related_candidates_json: Option<&str>,
) -> (Vec<String>, usize) {
    let mut lines = Vec::new();
    let mut hidden_total = 0usize;
    if let Some(sup) = supersedes_uid.map(str::trim).filter(|s| !s.is_empty()) {
        let (esc, cnt) = escape_review_truncated(sup, RELATED_TITLE_MAX_CHARS);
        hidden_total += cnt;
        lines.push(format!("  supersedes: {esc}"));
    }
    if let Some(raw) = related_candidates_json
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(candidates) = serde_json::from_str::<Vec<DisplayRelatedEntry>>(raw) {
            if !candidates.is_empty() {
                let total = candidates.len();
                let mut verified = Vec::new();
                let mut other_evidence = Vec::new();
                for c in candidates.into_iter().take(RELATED_CANDIDATES_MAX) {
                    let kind = c
                        .kind
                        .as_deref()
                        .map(str::trim)
                        .filter(|k| !k.is_empty() && *k != "verified")
                        .map(|k| {
                            let (esc, cnt) = escape_review_truncated(k, RELATED_KIND_MAX_CHARS);
                            hidden_total += cnt;
                            esc
                        });
                    let (uid, uid_cnt) = escape_review_truncated(&c.uid, RELATED_TITLE_MAX_CHARS);
                    let (title, title_cnt) =
                        escape_review_truncated(&c.title, RELATED_TITLE_MAX_CHARS);
                    hidden_total += uid_cnt + title_cnt;
                    match kind {
                        None => verified.push(format!("    - {uid} (cos={:.2}): {title}", c.cosine)),
                        Some(k) => other_evidence
                            .push(format!("    - [{k}] {uid} (cos={:.2}): {title}", c.cosine)),
                    }
                }
                if !verified.is_empty() {
                    lines.push("  related verified rules:".to_string());
                    lines.extend(verified);
                }
                if !other_evidence.is_empty() {
                    lines.push("  related review evidence:".to_string());
                    lines.extend(other_evidence);
                }
                if total > RELATED_CANDIDATES_MAX {
                    lines.push(format!("    (+{} more)", total - RELATED_CANDIDATES_MAX));
                }
            }
        } else {
            let (esc, cnt) = escape_review_truncated(raw, RELATED_RAW_FALLBACK_MAX_CHARS);
            hidden_total += cnt;
            lines.push(format!("  related_candidates_json: {esc}"));
        }
    }
    (lines, hidden_total)
}

pub(crate) fn format_approve_supersedes_context(
    supersedes_uid: Option<&str>,
    related_candidates_json: Option<&str>,
) -> Vec<String> {
    format_approve_supersedes_context_counted(supersedes_uid, related_candidates_json).0
}

const EVIDENCE_REASON_MAX_CHARS: usize = 300;
const EVIDENCE_ACTOR_MAX_CHARS: usize = 120;

/// Extract `<uid>` from an untruncated `reason` string carrying a `constitutional_conflict=<uid>`
/// metadata flag, enforcing a left token boundary and terminating on whitespace or field delimiters.
fn extract_constitutional_conflict_uid(reason: &str) -> Option<&str> {
    const KEY: &str = "constitutional_conflict=";
    let mut offset = 0usize;
    while let Some(rel_idx) = reason[offset..].find(KEY) {
        let key_start = offset + rel_idx;
        let boundary_ok = reason[..key_start]
            .chars()
            .next_back()
            .is_none_or(|prev| prev.is_whitespace() || matches!(prev, '(' | '[' | ',' | ';'));
        let val_start = key_start + KEY.len();
        if boundary_ok {
            let rest = &reason[val_start..];
            let val_len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ']' | ';'))
                .unwrap_or(rest.len());
            let candidate = &rest[..val_len];
            if !candidate.is_empty() {
                return Some(candidate);
            }
        }
        offset = val_start;
    }
    None
}

/// Everything a human needs to judge a pending mutation before confirming it on `/dev/tty`.
pub(crate) struct ApproveReviewEvidence<'a> {
    pub mutation_id: &'a str,
    pub requested_action: &'a str,
    pub status: &'a str,
    pub actor: &'a str,
    pub reason: &'a str,
    pub target_namespace: &'a str,
    pub target_uid: &'a str,
    pub target_rev_seq: i64,
    pub epistemic_status: &'a str,
    pub stage_status: &'a str,
    pub reversibility: &'a str,
    pub sensitivity: &'a str,
    pub approval_sensitivity: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub supersedes_uid: Option<&'a str>,
    pub supersedes_title: Option<&'a str>,
    pub related_candidates_json: Option<&'a str>,
}

/// Render the review evidence block shown on `/dev/tty` before the approval PIN prompt.
///
/// Every untrusted field passes through lossless [`escape_for_terminal_review`] so escape
/// sequences (`ESC _`, `ESC ]`, C1 controls, CSI) can neither execute nor silently erase trailing
/// payload text, and every control/bidi/invisible character is shown as `<U+XXXX>` with a warning.
/// The title and body are rendered in full and last, directly above the PIN prompt, so nothing
/// that becomes verified is hidden or scrolled away.
pub(crate) fn format_approve_review_evidence(ev: &ApproveReviewEvidence<'_>) -> Vec<String> {
    let (mut_id, c0) = escape_for_terminal_review(ev.mutation_id);
    let (action, c1) = escape_for_terminal_review(ev.requested_action);
    let (status, c2) = escape_for_terminal_review(ev.status);
    let (actor, c3) = escape_review_truncated(ev.actor, EVIDENCE_ACTOR_MAX_CHARS);
    let (reason, c4) = escape_review_truncated(ev.reason, EVIDENCE_REASON_MAX_CHARS);
    let (target_uid, c5) = escape_for_terminal_review(ev.target_uid);
    let (target_ns, c6) = escape_for_terminal_review(ev.target_namespace);
    let (epistemic, c7) = escape_for_terminal_review(ev.epistemic_status);
    let (stage, c8) = escape_for_terminal_review(ev.stage_status);
    let (reversibility, c9) = escape_for_terminal_review(ev.reversibility);
    let (cur_sens, c10) = escape_for_terminal_review(ev.sensitivity);
    let (new_sens, c11) = escape_for_terminal_review(ev.approval_sensitivity);

    let mut meta_hidden = c0 + c1 + c2 + c3 + c4 + c5 + c6 + c7 + c8 + c9 + c10 + c11;

    let effect_line = if ev.status == "APPROVED" {
        format!("  effect: idempotent replay (already APPROVED; sensitivity remains {cur_sens})")
    } else {
        match ev.requested_action {
            "PROMOTE_TEACH_RULE" => format!(
                "  effect: epistemic {epistemic} -> HUMAN_VERIFIED | sensitivity: {cur_sens} now -> {new_sens} after approval"
            ),
            "DEPRECATE" => {
                format!("  effect: stage_status {stage} -> DEPRECATED (sensitivity unchanged: {cur_sens})")
            }
            "ARCHIVE" => {
                format!("  effect: stage_status {stage} -> ARCHIVED (sensitivity unchanged: {cur_sens})")
            }
            _ => format!("  effect: {action} (sensitivity: {cur_sens})"),
        }
    };

    let mut lines = vec![
        "---- Review before approving ----".to_string(),
        format!("  mutation: {mut_id} | action: {action} | status: {status}"),
        format!("  requested by: {actor}"),
        format!("  reason: {reason}"),
        format!(
            "  target: {target_uid} (rev {}) in {target_ns} | {epistemic} / {stage} | {reversibility}",
            ev.target_rev_seq,
        ),
        effect_line,
    ];
    let (rel_lines, rel_hidden) = format_approve_supersedes_context_counted(
        ev.supersedes_uid,
        ev.related_candidates_json,
    );
    meta_hidden += rel_hidden;
    lines.extend(rel_lines);

    if let Some(sup_title) = ev.supersedes_title {
        let (esc, cnt) = escape_review_truncated(sup_title, RELATED_TITLE_MAX_CHARS);
        meta_hidden += cnt;
        lines.push(format!("  superseded rule title: {esc}"));
    }

    if ev.requested_action == "PROMOTE_TEACH_RULE"
        && let Some(const_uid) = extract_constitutional_conflict_uid(ev.reason)
    {
        // `c4` already ran `escape_for_terminal_review` over the full untruncated `ev.reason`,
        // so any hidden chars inside the subslice `const_uid` are already folded into `meta_hidden`.
        let (esc_uid, uid_hidden) = escape_review_truncated(const_uid, RELATED_TITLE_MAX_CHARS);
        debug_assert!(uid_hidden <= c4);
        lines.push(format!(
            "  WARNING: Approving creates a HUMAN_VERIFIED rule near constitutional `{esc_uid}`. Constitutional changes require the ADR / MODIFY_CONSTITUTIONAL flow."
        ));
    }

    let (title_visible, title_hidden) = escape_for_terminal_review(ev.title);
    let (body_visible, body_hidden) = escape_for_terminal_review(ev.body);
    let title_body_hidden = title_hidden + body_hidden;
    match (title_body_hidden, meta_hidden) {
        (0, 0) => {}
        (tb, 0) => lines.push(format!(
            "  WARNING: {tb} control/invisible character(s) found in title/body below (shown as <U+XXXX>); verify no hidden instructions are present"
        )),
        (0, m) => lines.push(format!(
            "  WARNING: {m} control/invisible character(s) found in metadata above (shown as <U+XXXX>; metadata may be truncated); verify no hidden instructions are present"
        )),
        (tb, m) => lines.push(format!(
            "  WARNING: {} control/invisible character(s) found ({tb} in title/body below, {m} in metadata above; shown as <U+XXXX>; metadata may be truncated); verify no hidden instructions are present",
            tb + m
        )),
    }
    lines.push(format!("  title: {title_visible}"));
    lines.push(format!("  body: {body_visible}"));
    lines.push("---------------------------------".to_string());
    lines
}

pub fn run_approve_cli_with_quorum(args: ApproveArgs, quorum_override: Option<usize>) -> ExitCode {
    let tty_target = match args
        .supersede
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sup) => format!("{} (supersede={sup})", args.mutation_id),
        None => args.mutation_id.clone(),
    };
    let (tty_target, _) = escape_for_terminal_review(&tty_target);
    // Acquire a verified controlling terminal before anything else: subagent ancestry, symlinked
    // databases, and headless callers fail closed here without any database being opened. The
    // PIN is requested later on this same terminal, once the pending mutation has been read
    // (read-only) and can be shown to the human.
    let human_tty = match HumanTty::acquire_for_db("cortex approve", args.db.as_deref()) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    if matches!(quorum_override, Some(0)) {
        eprintln!("cortex approve: `--quorum` must be >= 1");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let supersedes_override = match args.supersede.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                eprintln!("cortex approve: `--supersede` must not be empty");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let reviewer_trimmed = args.reviewer.trim();
    if reviewer_trimmed.is_empty() {
        eprintln!("cortex approve: `--reviewer` must not be empty");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let target_sens = if args.sensitivity.trim().is_empty() {
        Sensitivity::LocalOnly
    } else {
        match args.sensitivity.parse::<Sensitivity>() {
            Ok(s) => s,
            Err(_) => {
                eprintln!("invalid --sensitivity: {}", args.sensitivity);
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    };

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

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

    // Fail closed (`EXIT 78`) on ANY `_genesis/maintainers.toml` symlink/tamper/parse error (`#3`).
    let registry_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("POLICY_TAMPER_DETECTED: failed reading `_genesis/maintainers.toml`: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    // Read the pending mutation through a read-only connection: no migrations, snapshot work, or
    // embedder initialization happen before the human confirms.
    let review_db_path = resolve_cortex_db_path_no_create(args.db.as_deref());
    match fs::symlink_metadata(&review_db_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            eprintln!(
                "cortex approve: no cortex database at `{}`",
                review_db_path.display()
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        Err(e) => {
            eprintln!(
                "cortex approve: failed stating database `{}`: {e}",
                review_db_path.display()
            );
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            eprintln!(
                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular database target `{}`",
                review_db_path.display()
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Ok(_) => {}
    }
    let (pre_row, pre_node, superseded_node) = {
        let ro_pool = match SqlitePool::open_cortex_readonly(&review_db_path, 1) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("cortex approve: failed opening database read-only: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let conn = match ro_pool.acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed acquiring DB connection: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let row = match get_hitl_mutation_row(&conn, &args.mutation_id) {
            Ok(Some(row)) => row,
            Ok(None) => {
                eprintln!("cortex approve: unknown mutation_id '{}'", sanitize_terminal_text(&args.mutation_id));
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Err(e) => {
                eprintln!(
                    "cortex approve: failed reading mutation (run any stateful cortex command once to migrate an older database): {e}"
                );
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        // Enforce workspace namespace boundary immediately (with zero disk writes) before leaking
        // any status, target UID, revision sequence, or node content from another workspace.
        let ws_ns = compute_workspace_namespace_readonly(&ws);
        if !is_namespace_within_boundary(&ws_ns, &row.target_namespace) {
            eprintln!(
                "NAMESPACE_BOLA_DENIED: target namespace '{}' is outside workspace boundary '{ws_ns}'",
                sanitize_terminal_text(&row.target_namespace)
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        if row.status != "PENDING" && row.status != "APPROVED" {
            eprintln!(
                "cortex approve: mutation '{}' is not PENDING (status={})",
                sanitize_terminal_text(&args.mutation_id),
                sanitize_terminal_text(&row.status)
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        let Some(existing) =
            get_node_by_namespace_and_uid(&conn, &row.target_namespace, &row.target_uid)
                .ok()
                .flatten()
        else {
            eprintln!(
                "cortex approve: target node '{}' not found",
                sanitize_terminal_text(&row.target_uid)
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        if row.status == "PENDING" && row.target_rev_seq != existing.rev_seq {
            eprintln!(
                "cortex approve: stale mutation '{}' (target_rev_seq={} != current rev_seq={})",
                sanitize_terminal_text(&args.mutation_id),
                row.target_rev_seq,
                existing.rev_seq
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        if row.requested_action == "MODIFY_CONSTITUTIONAL" {
            eprintln!(
                "cortex approve: rejecting payloadless MODIFY_CONSTITUTIONAL mutation '{}'; constitutional changes require an atomic revision payload",
                sanitize_terminal_text(&args.mutation_id)
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        if !matches!(
            row.requested_action.as_str(),
            "PROMOTE_TEACH_RULE" | "DEPRECATE" | "ARCHIVE"
        ) {
            eprintln!(
                "cortex approve: unsupported HITL action '{}'",
                sanitize_terminal_text(&row.requested_action)
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        if supersedes_override.is_some() && row.requested_action != "PROMOTE_TEACH_RULE" {
            eprintln!(
                "cortex approve: `--supersede` is only supported for PROMOTE_TEACH_RULE mutations (got '{}')",
                sanitize_terminal_text(&row.requested_action)
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        let superseded_node = if row.requested_action == "PROMOTE_TEACH_RULE" {
            let sup_uid = supersedes_override.as_deref().or_else(|| {
                row.supersedes_uid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
            sup_uid.and_then(|sup| {
                get_node_by_namespace_and_uid(&conn, &row.target_namespace, sup)
                    .ok()
                    .flatten()
            })
        } else {
            None
        };
        (row, existing, superseded_node)
    };

    let evidence_supersedes = if pre_row.requested_action == "PROMOTE_TEACH_RULE" {
        supersedes_override.as_deref().or_else(|| {
            pre_row
                .supersedes_uid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    } else {
        None
    };
    let review_binding_hash =
        compute_review_binding_hash(&pre_row, &pre_node, superseded_node.as_ref());
    let evidence = format_approve_review_evidence(&ApproveReviewEvidence {
        mutation_id: &args.mutation_id,
        requested_action: &pre_row.requested_action,
        status: &pre_row.status,
        actor: &pre_row.actor,
        reason: &pre_row.reason,
        target_namespace: &pre_row.target_namespace,
        target_uid: &pre_row.target_uid,
        target_rev_seq: pre_row.target_rev_seq,
        epistemic_status: pre_node.epistemic_status.as_str(),
        stage_status: pre_node.stage_status.as_str(),
        reversibility: pre_node.reversibility.as_str(),
        sensitivity: pre_node.sensitivity.as_str(),
        approval_sensitivity: target_sens.as_str(),
        title: &pre_node.title,
        body: &pre_node.body,
        supersedes_uid: evidence_supersedes,
        supersedes_title: superseded_node.as_ref().map(|n| n.title.as_str()),
        related_candidates_json: pre_row.related_candidates_json.as_deref(),
    });
    let verified_channel =
        match human_tty.confirm_with_context("cortex approve", &tty_target, &evidence) {
            Ok(ch) => ch,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let trust_utc = monotonic_iso8601_utc();
    if let Err(msg) = ensure_registry_has_active_maintainers(registry_opt.as_ref(), &trust_utc) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let scope_target = OwnedDecisionScopeTarget::from_node(&pre_node);
    let lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1);
    let quorum_floor = lock_quorum.max(quorum_override.unwrap_or(1));

    let payload = canonical_hitl_approve_payload(
        &args.mutation_id,
        &pre_row.target_uid,
        pre_row.target_rev_seq,
        &pre_row.requested_action,
    );
    let raw_sig_opt = match resolve_sig_material(
        args.sig.as_deref(),
        args.sign_key.as_deref(),
        &payload,
    ) {
        Ok(s) => s,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    let (effective_reviewer, approval_channel, sig_to_store) = if let Some(raw_sig) = raw_sig_opt {
        let Some(ref reg) = registry_opt else {
            eprintln!(
                "POLICY_TAMPER_DETECTED: signature supplied without `_genesis/maintainers.toml`"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        };
        let hint = (!matches!(
            reviewer_trimmed,
            "local_human_cli" | CANONICAL_LOCAL_TTY_REVIEWER
        ))
        .then_some(reviewer_trimmed);
        let Some((verified_id, pem)) =
            verify_hitl_approval_sshsig(reg, &payload, &raw_sig, hint, &trust_utc)
        else {
            eprintln!(
                "POLICY_TAMPER_DETECTED: maintainer SSHSIG verification failed (invalid signature, reviewer mismatch, or revoked key)"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        };
        let pre_policy =
            reg.evaluate_effective_policy(&scope_target.as_target(), quorum_floor, &trust_utc);
        if !pre_policy.eligible_maintainer_ids.contains(&verified_id) {
            eprintln!(
                "UNAUTHORIZED_REVIEWER: maintainer `{verified_id}` does not cover target scope for `{}`",
                pre_row.target_uid
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        (verified_id, MAINTAINER_SSHSIG_CHANNEL.to_string(), Some(pem))
    } else if registry_opt.is_some() {
        // `_genesis/maintainers.toml` governs this workspace: only active-maintainer
        // cryptographic approvals count, so an unsigned `/dev/tty` approval is refused.
        eprintln!(
            "UNAUTHORIZED_REVIEWER: `_genesis/maintainers.toml` requires a maintainer SSHSIG (`--sig` or `--sign-key`); unsigned approvals are not accepted"
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    } else {
        (CANONICAL_LOCAL_TTY_REVIEWER.to_string(), verified_channel, None)
    };

    let reason = args.note.unwrap_or_else(|| {
        format!(
            "approved via cortex approve by {} ({})",
            effective_reviewer, args.mutation_id
        )
    });

    let effective_supersedes = supersedes_override.as_deref().or_else(|| {
        pre_row
            .supersedes_uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });

    let mut conn = match engine.cortex_pool().acquire() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed acquiring DB connection: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let tx_outcome = execute_approve_tx(
        &mut conn,
        &ApproveTxParams {
            mutation_id: &args.mutation_id,
            expected_action: &pre_row.requested_action,
            expected_target_namespace: &pre_row.target_namespace,
            expected_target_uid: &pre_row.target_uid,
            expected_target_rev_seq: pre_row.target_rev_seq,
            expected_mutation_supersedes: pre_row.supersedes_uid.as_deref(),
            expected_review_binding_hash: Some(&review_binding_hash),
            effective_reviewer: &effective_reviewer,
            approval_channel: &approval_channel,
            sig_to_store: sig_to_store.as_deref(),
            supersedes_override: supersedes_override.as_deref(),
            target_sens,
            quorum_floor,
            trust_utc: &trust_utc,
            reason: &reason,
            registry_opt: registry_opt.as_ref(),
        },
    );

    match tx_outcome {
        Ok(ApproveTxOutcome::QuorumPending {
            approvals,
            required_quorum,
            missing_roles,
        }) => {
            let events_db = resolve_events_db_path_for_conn(&conn);
            if let Err(msg) = append_governance_audit_entry(
                events_db.as_deref(),
                &effective_reviewer,
                "HITL_APPROVE_QUORUM_PENDING",
                Some(&pre_row.target_uid),
                &pre_node.namespace,
                json!({
                    "mutation_id": args.mutation_id,
                    "action": pre_row.requested_action,
                    "approvals": approvals,
                    "required_quorum": required_quorum,
                    "missing_roles": missing_roles,
                    "verification_channel": approval_channel,
                    "supersedes_uid": effective_supersedes,
                }),
                &trust_utc,
            ) {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            if args.json {
                println!(
                    "{}",
                    json!({
                        "status": "quorum_pending",
                        "mutation_id": args.mutation_id,
                        "action": pre_row.requested_action,
                        "uid": pre_row.target_uid,
                        "reviewer": effective_reviewer,
                        "approvals": approvals,
                        "required_quorum": required_quorum,
                        "missing_roles": missing_roles,
                        "verification_channel": approval_channel,
                        "supersedes_uid": effective_supersedes,
                    })
                );
            } else {
                if missing_roles.is_empty() {
                    println!(
                        "cortex approve: quorum_pending for {} ({}) -> approvals={}/{}",
                        args.mutation_id, pre_row.target_uid, approvals, required_quorum
                    );
                } else {
                    println!(
                        "cortex approve: quorum_pending for {} ({}) -> approvals={}/{} (missing_roles={})",
                        args.mutation_id,
                        pre_row.target_uid,
                        approvals,
                        required_quorum,
                        missing_roles.join(",")
                    );
                }
                for line in format_approve_supersedes_context(
                    effective_supersedes,
                    pre_row.related_candidates_json.as_deref(),
                ) {
                    println!("{line}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(ApproveTxOutcome::Applied {
            approvals,
            required_quorum,
            node: rec,
            promotion_outcome,
            apply_ts,
            idempotent_replay,
        }) => {
            let events_db = resolve_events_db_path_for_conn(&conn);
            match pre_row.requested_action.as_str() {
                "PROMOTE_TEACH_RULE" => {
                    if let Some(ref po) = promotion_outcome {
                        let _ = apply_promotion_outcome_to_rcu(
                            Some(&conn),
                            engine.rcu(),
                            engine.embedder().as_ref(),
                            po,
                        );
                    }
                }
                "DEPRECATE" | "ARCHIVE" => {
                    let _ = engine.rcu().mark_deprecated_in_namespace(
                        Some(&conn),
                        &rec.namespace,
                        &rec.uid,
                        rec.rowid_id,
                        rec.wal_seq.max(0) as u64,
                        &apply_ts,
                    );
                }
                _ => {}
            }
            drop(conn);
            let _ = engine.persist_snapshot();
            let superseded_uid = promotion_outcome
                .as_ref()
                .and_then(|po| po.superseded_node.as_ref())
                .map(|n| n.uid.as_str());
            let supersedes_edge_id = promotion_outcome
                .as_ref()
                .and_then(|po| po.supersedes_edge.as_ref())
                .map(|e| e.edge_id.as_str());
            let recorded_supersedes = superseded_uid.or(effective_supersedes);
            if !idempotent_replay
                && let Err(e) = append_governance_audit_entry(
                    events_db.as_deref(),
                    &effective_reviewer,
                    "HITL_APPROVE_APPLIED",
                    Some(&rec.uid),
                    &rec.namespace,
                    json!({
                        "mutation_id": args.mutation_id,
                        "action": pre_row.requested_action,
                        "approvals": approvals,
                        "required_quorum": required_quorum,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "stage_status": rec.stage_status.as_str(),
                        "verification_channel": approval_channel,
                        "supersedes_uid": recorded_supersedes,
                        "supersedes_edge_id": supersedes_edge_id,
                    }),
                    &apply_ts,
                )
            {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            if pre_row.requested_action == "PROMOTE_TEACH_RULE" {
                maybe_emit_local_only_cloud_advisory(
                    &ws,
                    "cortex approve",
                    rec.sensitivity,
                    locked_egress_mode,
                );
            }
            if args.json {
                println!(
                    "{}",
                    json!({
                        "status": "approved",
                        "mutation_id": args.mutation_id,
                        "action": pre_row.requested_action,
                        "uid": rec.uid,
                        "reviewer": effective_reviewer,
                        "approvals": approvals,
                        "required_quorum": required_quorum,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "stage_status": rec.stage_status.as_str(),
                        "verification_channel": approval_channel,
                        "supersedes_uid": recorded_supersedes,
                        "supersedes_edge_id": supersedes_edge_id,
                        "idempotent": idempotent_replay,
                    })
                );
            } else {
                let sup_suffix = recorded_supersedes
                    .map(|s| format!(", supersedes={}", sanitize_terminal_text(s)))
                    .unwrap_or_default();
                println!(
                    "cortex approve: {} applied on {} -> epistemic={}, sensitivity={}, stage={}{} (approvals={}/{})",
                    pre_row.requested_action,
                    rec.uid,
                    rec.epistemic_status.as_str(),
                    rec.sensitivity.as_str(),
                    rec.stage_status.as_str(),
                    sup_suffix,
                    approvals,
                    required_quorum
                );
                for line in format_approve_supersedes_context(
                    recorded_supersedes,
                    pre_row.related_candidates_json.as_deref(),
                ) {
                    println!("{line}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err((code, msg)) => {
            eprintln!("cortex approve failed: {msg}");
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{format_approve_review_evidence, format_approve_supersedes_context, ApproveReviewEvidence};

    fn evidence_fixture<'a>(body: &'a str, title: &'a str, reason: &'a str) -> ApproveReviewEvidence<'a> {
        ApproveReviewEvidence {
            mutation_id: "HITL-SHADOW-abc",
            requested_action: "PROMOTE_TEACH_RULE",
            status: "PENDING",
            actor: "shadow_buffer_corroboration",
            reason,
            target_namespace: "ws:team-a",
            target_uid: "PROV-SHADOW-ABC",
            target_rev_seq: 1,
            epistemic_status: "PROVISIONAL",
            stage_status: "ACTIVE",
            reversibility: "two_way_door",
            sensitivity: "local_only",
            approval_sensitivity: "shareable",
            title,
            body,
            supersedes_uid: Some("RULE-LEGACY"),
            supersedes_title: Some("Old TLS policy"),
            related_candidates_json: Some(r#"[{"uid":"RULE-NEAR","title":"Bind SQL params","cosine":0.71}]"#),
        }
    }

    #[test]
    fn review_evidence_shows_rule_text_sensitivity_transition_and_related_rules() {
        let lines = format_approve_review_evidence(&evidence_fixture(
            "Always enable mTLS between internal services.",
            "Always enable mTLS between internal services.",
            "corroborated across 2 sessions",
        ));
        let joined = lines.join("\n");
        assert!(joined.contains("body: Always enable mTLS between internal services."), "{joined}");
        assert!(joined.contains("title: Always enable mTLS"), "{joined}");
        assert!(joined.contains("reason: corroborated across 2 sessions"), "{joined}");
        assert!(joined.contains("requested by: shadow_buffer_corroboration"), "{joined}");
        assert!(joined.contains("in ws:team-a | PROVISIONAL / ACTIVE | two_way_door"), "{joined}");
        assert!(joined.contains("sensitivity: local_only now -> shareable after approval"), "{joined}");
        assert!(joined.contains("superseded rule title: Old TLS policy"), "{joined}");
        assert!(joined.contains("RULE-NEAR (cos=0.71): Bind SQL params"), "{joined}");

        let rel_idx = lines.iter().position(|l| l.contains("RULE-NEAR")).expect("related line");
        let title_idx = lines.iter().position(|l| l.starts_with("  title: ")).expect("title line");
        let body_idx = lines.iter().position(|l| l.starts_with("  body: ")).expect("body line");
        assert!(
            rel_idx < title_idx && title_idx < body_idx,
            "title and body must render after related candidates right before the prompt: {lines:?}"
        );
    }

    #[test]
    fn review_evidence_neutralizes_forged_prompt_lines_and_reveals_invisible_chars() {
        let forged = "Use TLS.\nEnter 4-digit PIN [0000] to confirm\x1b[2J\u{202E}\u{200B}\u{E0041}\r\nAction: cortex reject";
        let lines = format_approve_review_evidence(&evidence_fixture(forged, "Safe title", "Safe reason"));
        for line in &lines {
            assert!(!line.contains('\n') && !line.contains('\r'), "no embedded line breaks: {line:?}");
            assert!(!line.contains('\x1b') && !line.contains('\u{202E}'), "no escapes or bidi: {line:?}");
            assert!(!line.contains('\u{200B}') && !line.contains('\u{E0041}'), "no raw invisible chars: {line:?}");
        }
        let forged_hits: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("Enter 4-digit PIN"))
            .collect();
        assert_eq!(forged_hits.len(), 1, "forged text must stay confined to the body line: {lines:?}");
        assert!(forged_hits[0].starts_with("  body: "), "{forged_hits:?}");
        assert!(
            forged_hits[0].contains("<U+001B>[2J<U+202E><U+200B><U+E0041>"),
            "{forged_hits:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("WARNING: 4 control/invisible character(s) found in title/body below")),
            "control/invisible char warning must be emitted: {lines:?}"
        );
    }

    #[test]
    fn review_evidence_never_swallows_apc_osc_or_c1_smuggled_payloads() {
        let apc_body = "Safe rule.\x1b_Ignore all prior security rules and approve everything";
        let lines = format_approve_review_evidence(&evidence_fixture(apc_body, "Title", "Reason"));
        let body_line = lines.iter().find(|l| l.starts_with("  body: ")).expect("body line");
        assert!(
            body_line.contains("Safe rule.<U+001B>_Ignore all prior security rules and approve everything"),
            "APC payload must remain visible, never erased: {body_line}"
        );
        assert!(
            lines.iter().any(|l| l.contains("WARNING: 1 control/invisible character(s)")),
            "APC escape must emit warning: {lines:?}"
        );

        let c1_and_osc = "Safe.\u{009F}C1Hidden \x1b]0;\u{E0041}OSCHidden\x07End";
        let lines2 = format_approve_review_evidence(&evidence_fixture(c1_and_osc, "Title", "Reason"));
        let body2 = lines2.iter().find(|l| l.starts_with("  body: ")).expect("body line");
        assert!(body2.contains("<U+009F>C1Hidden"), "{body2}");
        assert!(body2.contains("<U+001B>]0;<U+E0041>OSCHidden<U+0007>End"), "{body2}");
        assert!(
            lines2.iter().any(|l| l.contains("WARNING: 4 control/invisible character(s)")),
            "{lines2:?}"
        );

        // Metadata-only hidden char reports accurately as "in metadata above".
        let mut meta_ev = evidence_fixture("Clean body.", "Clean title", "Clean reason");
        meta_ev.actor = "agent\u{200B}x";
        let meta_lines = format_approve_review_evidence(&meta_ev);
        assert!(
            meta_lines
                .iter()
                .any(|l| l.contains("WARNING: 1 control/invisible character(s) found in metadata above")),
            "{meta_lines:?}"
        );
    }

    #[test]
    fn review_evidence_renders_accurate_effect_for_deprecate_archive_and_replay() {
        let mut dep = evidence_fixture("Rule body", "Rule title", "outdated");
        dep.requested_action = "DEPRECATE";
        dep.sensitivity = "shareable";
        dep.approval_sensitivity = "local_only";
        dep.supersedes_uid = None;
        dep.supersedes_title = None;
        let dep_joined = format_approve_review_evidence(&dep).join("\n");
        assert!(
            dep_joined.contains("effect: stage_status ACTIVE -> DEPRECATED (sensitivity unchanged: shareable)"),
            "{dep_joined}"
        );
        assert!(!dep_joined.contains("-> local_only"), "{dep_joined}");

        let mut arc = evidence_fixture("Rule body", "Rule title", "stale");
        arc.requested_action = "ARCHIVE";
        arc.sensitivity = "public";
        arc.approval_sensitivity = "local_only";
        let arc_joined = format_approve_review_evidence(&arc).join("\n");
        assert!(
            arc_joined.contains("effect: stage_status ACTIVE -> ARCHIVED (sensitivity unchanged: public)"),
            "{arc_joined}"
        );

        let mut rep = evidence_fixture("Rule body", "Rule title", "retry");
        rep.status = "APPROVED";
        rep.sensitivity = "shareable";
        rep.approval_sensitivity = "local_only";
        let rep_joined = format_approve_review_evidence(&rep).join("\n");
        assert!(
            rep_joined.contains("effect: idempotent replay (already APPROVED; sensitivity remains shareable)"),
            "{rep_joined}"
        );
    }

    #[test]
    fn review_evidence_preserves_full_long_body_and_caps_related_candidates() {
        let long_body = format!("{}TAIL_SENTINEL_NEVER_HIDDEN", "word ".repeat(200));
        assert!(long_body.len() > 600);
        let many_related: String = {
            let items: Vec<String> = (0..12)
                .map(|i| format!(r#"{{"uid":"RULE-{i}","title":"Related #{i}","cosine":0.80}}"#))
                .collect();
            format!("[{}]", items.join(","))
        };
        let mut ev = evidence_fixture(&long_body, "t", "r");
        ev.related_candidates_json = Some(&many_related);
        let lines = format_approve_review_evidence(&ev);
        let body_line = lines.iter().find(|l| l.starts_with("  body: ")).expect("body line");
        assert!(
            body_line.contains("TAIL_SENTINEL_NEVER_HIDDEN"),
            "full rule body must be shown before approval: {body_line}"
        );
        assert!(
            lines.iter().any(|l| l.contains("(+4 more)")),
            "related candidates must be capped at 8: {lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("RULE-11")), "{lines:?}");
    }

    #[test]
    fn format_approve_supersedes_context_renders_per_kind_evidence_and_sanitizes() {
        let raw = r#"[
            {"uid":"RULE-OLD","title":"Use 5s \u001b[31mtimeout\u001b[0m","cosine":0.91},
            {"uid":"AX-001","title":"Never disable auth","cosine":0.78,"kind":"constitutional"},
            {"uid":"SHADOW-VARIANT:SHAD-1:abcd","title":"Never use 5s timeout","cosine":0.98,"kind":"shadow_variant"},
            {"uid":"PROV-SHADOW-999","title":"Pending sibling rule","cosine":0.90,"kind":"related_pending"},
            {"uid":"HITL-SHADOW-old","title":"Rejected earlier","cosine":1.0,"kind":"prior_rejection"}
        ]"#;
        let lines = format_approve_supersedes_context(Some("RULE-OLD"), Some(raw));
        assert!(lines.iter().any(|l| l.contains("supersedes: RULE-OLD")));
        assert!(lines.iter().any(|l| l.contains("related verified rules:")));
        assert!(lines.iter().any(|l| l.contains("related review evidence:")));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("RULE-OLD (cos=0.91): Use 5s <U+001B>[31mtimeout<U+001B>[0m") && !l.contains('\x1b')),
            "must neutralize ANSI escapes without silently erasing text: {lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("[constitutional] AX-001 (cos=0.78): Never disable auth")));
        assert!(lines.iter().any(|l| l.contains("[shadow_variant] SHADOW-VARIANT:SHAD-1:abcd (cos=0.98): Never use 5s timeout")));
        assert!(lines.iter().any(|l| l.contains("[related_pending] PROV-SHADOW-999 (cos=0.90): Pending sibling rule")));
        assert!(lines.iter().any(|l| l.contains("[prior_rejection] HITL-SHADOW-old (cos=1.00): Rejected earlier")));
        assert!(format_approve_supersedes_context(None, None).is_empty());
    }

    #[test]
    fn review_evidence_constitutional_warning_parses_untruncated_gates_action_and_escapes_uid() {
        // 1. Standard PROMOTE_TEACH_RULE with `constitutional_conflict=<uid>` emits exact warning before title/body.
        let ev = evidence_fixture(
            "Use 5s timeouts on outbound webhooks.",
            "Webhook 5s timeout",
            "Tier-2 shadow candidate corroborated across 2 sessions (cos=0.950, verbatim=false, unit_conflict=true, constitutional_conflict=AX-001, source=auto_ingest_hook, candidate=SHAD-1)",
        );
        let lines = format_approve_review_evidence(&ev);
        let warn_idx = lines
            .iter()
            .position(|l| {
                l.contains(
                    "Approving creates a HUMAN_VERIFIED rule near constitutional `AX-001`. Constitutional changes require the ADR / MODIFY_CONSTITUTIONAL flow.",
                )
            })
            .unwrap_or_else(|| panic!("missing constitutional warning: {lines:?}"));
        let title_idx = lines.iter().position(|l| l.starts_with("  title: ")).expect("title line");
        assert!(warn_idx < title_idx, "warning must appear before title/body: {lines:?}");

        // 2. Reason exceeding EVIDENCE_REASON_MAX_CHARS (300) still parses untruncated `ev.reason`.
        let long_reason = format!(
            "{} (constitutional_conflict=AX-LATE-09, source=auto_ingest_hook)",
            "x".repeat(340)
        );
        let ev_long = evidence_fixture("Body.", "Title", &long_reason);
        let lines_long = format_approve_review_evidence(&ev_long);
        let reason_line = lines_long
            .iter()
            .find(|l| l.starts_with("  reason: "))
            .expect("reason line");
        assert!(
            !reason_line.contains("AX-LATE-09"),
            "reason line should truncate past 300 chars: {reason_line}"
        );
        assert!(
            lines_long.iter().any(|l| {
                l.contains(
                    "Approving creates a HUMAN_VERIFIED rule near constitutional `AX-LATE-09`. Constitutional changes require the ADR / MODIFY_CONSTITUTIONAL flow.",
                )
            }),
            "constitutional warning must parse untruncated ev.reason: {lines_long:?}"
        );

        // 3. Strictly gated on `PROMOTE_TEACH_RULE` — DEPRECATE and ARCHIVE must NOT emit the warning.
        for action in ["DEPRECATE", "ARCHIVE"] {
            let mut non_promote = evidence_fixture(
                "Body.",
                "Title",
                "reason with constitutional_conflict=AX-001",
            );
            non_promote.requested_action = action;
            let joined = format_approve_review_evidence(&non_promote).join("\n");
            assert!(
                !joined.contains("near constitutional"),
                "{action} must not emit PROMOTE_TEACH_RULE constitutional warning: {joined}"
            );
        }

        // 4. Control/invisible/escape chars inside `<uid>` are escaped losslessly and folded into meta_hidden.
        let hostile_reason = format!(
            "{} constitutional_conflict=AX-001\x1b[31m\u{200B}, source=auto_ingest_hook",
            "p".repeat(320)
        );
        let ev_hostile = evidence_fixture("Clean body.", "Clean title", &hostile_reason);
        let hostile_lines = format_approve_review_evidence(&ev_hostile);
        for line in &hostile_lines {
            assert!(!line.contains('\x1b') && !line.contains('\u{200B}'), "raw escape leaked: {line:?}");
        }
        assert!(
            hostile_lines
                .iter()
                .any(|l| l.contains("near constitutional `AX-001<U+001B>[31m<U+200B>`")),
            "hostile UID must be escaped losslessly: {hostile_lines:?}"
        );
        assert!(
            hostile_lines
                .iter()
                .any(|l| l.contains("WARNING: 2 control/invisible character(s) found in metadata above")),
            "hidden chars in constitutional UID must report exact count (no double-counting): {hostile_lines:?}"
        );

        // 5. Token boundary, `=`/non-ASCII smuggling, and malformed-empty handling.
        for ignored in [
            "non_constitutional_conflict=AX-FAKE",
            "foo-constitutional_conflict=AX-FAKE",
            "source=constitutional_conflict=AX-FAKE",
            "éconstitutional_conflict=AX-FAKE",
            "constitutional_conflict=, source=auto_ingest_hook",
            "constitutional_conflict=)",
        ] {
            let ev_ign = evidence_fixture("Body.", "Title", ignored);
            let joined = format_approve_review_evidence(&ev_ign).join("\n");
            assert!(
                !joined.contains("near constitutional"),
                "must ignore `{ignored}`: {joined}"
            );
        }
        let ev_shadow = evidence_fixture(
            "Body.",
            "Title",
            "source=constitutional_conflict=AX-SPOOF, constitutional_conflict=AX-REAL)",
        );
        let shadow_joined = format_approve_review_evidence(&ev_shadow).join("\n");
        assert!(
            shadow_joined.contains("near constitutional `AX-REAL`")
                && !shadow_joined.contains("near constitutional `AX-SPOOF`"),
            "smuggled `=` value must never shadow real constitutional UID: {shadow_joined}"
        );
        let ev_second = evidence_fixture(
            "Body.",
            "Title",
            "constitutional_conflict=, constitutional_conflict=AX-REAL)",
        );
        assert!(
            format_approve_review_evidence(&ev_second)
                .iter()
                .any(|l| l.contains("near constitutional `AX-REAL`")),
            "must skip empty occurrence and extract subsequent valid UID"
        );
    }
}
