//! Stateless Read-Only Offline XML Fallback (`D3`, `GAP-08`).
//!
//! Reads `_genesis/constitution.yaml` and BLAKE3-stamped `docs/adr/*.md` / `_cortex/decisions/*.md`
//! directly from disk via `O_NOFOLLOW` (`0` SQLite, `0` models) when `cortex serve` is offline.

#![forbid(unsafe_code)]

mod adr_verify;
mod dedup;
mod dedup_hash;
mod step_fast_path;

use adr_verify::{
    OfflineAdrScanState, apply_offline_lifecycle_ledger, collect_stamped_adrs_in_dir,
    resolve_offline_amended_by,
};

pub use dedup::{
    build_stateless_offline_xml_fallback_deduped,
    build_stateless_offline_xml_fallback_deduped_with_epoch,
    format_drift_notice_once_for_workspace, format_offline_notice_once,
    format_offline_notice_once_for_workspace, is_timeout_circuit_open,
    record_timeout_and_should_fallback, reset_timeout_circuit_breaker,
    should_emit_mismatch_notice_once_for_workspace, StatelessFallbackOutcome,
    OFFLINE_DAEMON_SESSION_WARNING, STATELESS_DEDUP_TTL_SECS,
};
pub(crate) use dedup::{
    current_unix_time, is_timestamp_fresh, load_or_create_dedup_key, read_verified_marker,
    resolve_private_dedup_dir, write_marker_atomic,
};
#[cfg(test)]
pub(in crate::harnesses) use dedup::compute_session_scope_hex_with_epoch;
pub use step_fast_path::{
    check_pre_invocation_step_fast_path, commit_pre_invocation_step_fast_path,
    evaluate_pre_invocation_step_fast_path, StepFastPathDecision,
};

use crate::grants::GrantCallerIdentity;
use crate::harnesses::io_safe::verify_dir_chain_nofollow;
use crate::ipc::peer_process::{
    REAUTH_DEDUP_SCOPE_PREFIX, REAUTH_SUBAGENT_DEDUP_SCOPE_PREFIX, RESERVED_CLIENT_TRACE,
    UNVERIFIED_ANCESTRY_TRACE_PREFIX, is_reserved_internal_trace_prefix,
};
use crate::serve::monotonic_iso8601_utc;
use crate::xml_envelope::{
    ActiveGrantItem, LoadedRecallGrants, RecallEnvelopeData, RecallGrantsVisibility,
    RecallNodeItem, RevokedDecisionItem, generate_csprng_nonce_128,
    load_recall_grants_for_workspace_with_visibility,
    render_cortex_context_xml_with_report_for_query,
};
use cortex_core::{
    verify_policy_lock_nofollow, Constitution, MaintainersRegistry,
};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Canonical prefix banner emitted when `cortex serve` is offline and stateless fallback activates.
pub const STATELESS_OFFLINE_BANNER: &str =
    "[CORTEX-OS: daemon offline — stateless Git snapshot active]";

/// Return `true` only when `workspace_root` contains at least one CORTEX-OS marker directory
/// (`_genesis`, `_cortex`, `.cortex`, or `docs/adr`), avoiding spurious banners in bare repos.
pub fn workspace_has_cortex_markers(workspace_root: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(workspace_root) else { return false };
    if meta.file_type().is_symlink() || !meta.is_dir() { return false; }
    for dir in ["_genesis", "_cortex", ".cortex"] {
        if fs::symlink_metadata(workspace_root.join(dir))
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            return true;
        }
    }
    matches!(verify_dir_chain_nofollow(workspace_root, &["docs", "adr"]), Ok(true))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    cortex_core::util::truncate_utf8_bytes_ellipsis(s, max_bytes)
}

fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "the" | "and" | "for" | "that" | "this" | "with" | "from" | "are" | "was" | "were"
            | "have" | "has" | "had" | "not" | "but" | "you" | "your" | "our" | "all" | "can"
            | "will" | "just" | "into" | "out" | "about" | "use" | "using" | "bir" | "icin"
            | "için" | "ile" | "ama" | "fakat" | "veya" | "gibi" | "daha" | "olan" | "olarak"
            | "kadar" | "sonra" | "once" | "önce" | "bunu" | "bunun" | "nasil" | "nasıl"
            | "neden" | "hangi" | "her" | "cok" | "çok"
    )
}

fn tokenize_words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .filter(|s| s.chars().count() >= 3 && !is_stopword(s))
}

fn tokenize_query_keywords(query: &str) -> Vec<String> {
    let mut toks: Vec<String> = tokenize_words(query).collect();
    toks.sort();
    toks.dedup();
    toks
}

fn count_keyword_hits(node: &RecallNodeItem, keywords: &[String]) -> usize {
    if keywords.is_empty() { return 0; }
    let mut node_tokens: HashSet<String> = tokenize_words(&node.uid).collect();
    node_tokens.extend(tokenize_words(&node.title));
    node_tokens.extend(tokenize_words(&node.body));
    keywords.iter().filter(|kw| node_tokens.contains(kw.as_str())).count()
}

fn count_revoked_keyword_hits(item: &RevokedDecisionItem, keywords: &[String]) -> usize {
    if keywords.is_empty() {
        return 0;
    }
    let mut node_tokens: HashSet<String> = tokenize_words(&item.uid).collect();
    node_tokens.extend(tokenize_words(&item.title));
    node_tokens.extend(tokenize_words(&item.body));
    keywords
        .iter()
        .filter(|kw| node_tokens.contains(kw.as_str()))
        .count()
}

/// Loud fail-closed security alert emitted when `policy.lock.json` is tampered or drifted (`H12`).
pub const STATELESS_POLICY_TAMPER_BANNER: &str =
    "[CORTEX-OS SECURITY ALERT: POLICY_TAMPER_DETECTED — workspace constitution/ADR injection suppressed fail-closed]";

/// Build a fail-closed CSPRNG-delimited tamper alert envelope with ZERO workspace axioms, ADRs, or grants (`H12`).
pub fn build_policy_tamper_warning_xml(reason: &str) -> String {
    let nonce = generate_csprng_nonce_128()
        .unwrap_or_else(|_| "00000000000000000000000000000000".to_string());
    let escaped = cortex_core::xml_safe::xml_escape(truncate_utf8_bytes(reason.trim(), 400).as_str());
    format!(
        "{STATELESS_POLICY_TAMPER_BANNER}\n<cortex_context_{nonce}>\n<policy_tamper_alert code=\"POLICY_TAMPER_DETECTED\">{escaped}</policy_tamper_alert>\n</cortex_context_{nonce}>"
    )
}

#[derive(Debug, Clone)]
pub(super) enum StatelessCandidatesOutcome {
    Ready {
        active: Vec<RecallNodeItem>,
        revoked: Vec<RevokedDecisionItem>,
    },
    Empty,
    PolicyTamper(String),
    StrictlyLocalSuppressed,
}

pub(super) fn collect_stateless_fallback_candidates(
    ws: &Path,
    query: &str,
) -> StatelessCandidatesOutcome {
    collect_stateless_fallback_candidates_mode(ws, query, false)
}

pub(super) fn collect_stateless_fallback_candidates_mode(
    ws: &Path,
    query: &str,
    bootstrap_mode: bool,
) -> StatelessCandidatesOutcome {
    collect_stateless_fallback_candidates_with_paths(ws, query, &[], bootstrap_mode)
}

pub(super) fn collect_stateless_fallback_candidates_with_paths(
    ws: &Path,
    query: &str,
    active_paths: &[String],
    bootstrap_mode: bool,
) -> StatelessCandidatesOutcome {
    let Ok(ws_meta) = fs::symlink_metadata(ws) else {
        return StatelessCandidatesOutcome::Empty;
    };
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return StatelessCandidatesOutcome::Empty;
    }

    // `H12`: Verify `policy.lock.json` FIRST before reading `_genesis/constitution.yaml` or
    // `docs/adr/`. On ANY tamper/drift error, fail closed loudly with ZERO axioms/ADRs injected!
    let policy_lock_opt = match verify_policy_lock_nofollow(ws) {
        Ok(lock_opt) => lock_opt,
        Err(tamper_err) => return StatelessCandidatesOutcome::PolicyTamper(tamper_err),
    };
    if bootstrap_mode
        && let Some(ref lock) = policy_lock_opt
    {
        let locked_strictly_local = lock
            .effective_controls
            .egress_mode
            .trim()
            .eq_ignore_ascii_case("strictly_local")
            || lock
                .parent_controls_floor
                .as_ref()
                .is_some_and(|f| f.egress_mode.trim().eq_ignore_ascii_case("strictly_local"));
        if locked_strictly_local && !crate::ipc::verify_local_endpoint_from_config(ws) {
            return StatelessCandidatesOutcome::StrictlyLocalSuppressed;
        }
    }

    let mut candidates = Vec::new();
    // 1. Read `_genesis/constitution.yaml` once (load_from_workspace enforces O_NOFOLLOW + UID checks).
    let mut loaded_constitution = false;
    if matches!(verify_dir_chain_nofollow(ws, &["_genesis"]), Ok(true)) {
        match Constitution::load_from_workspace(ws) {
            Ok((doc, true)) => {
                loaded_constitution = true;
                if let Some(ref lock) = policy_lock_opt {
                    let ax_errs = cortex_core::check_required_axioms(&lock.effective_controls, &doc);
                    if !ax_errs.is_empty() {
                        return StatelessCandidatesOutcome::PolicyTamper(format!(
                            "POLICY_TAMPER_DETECTED: {}",
                            ax_errs.join("; ")
                        ));
                    }
                }
                for ax in doc.axioms {
                    candidates.push(RecallNodeItem {
                        title: format!("Constitutional Axiom {}", ax.id),
                        uid: ax.id,
                        node_type: "Axiom".to_string(),
                        body: truncate_utf8_bytes(&ax.statement, 320),
                        epistemic_status: "CONSTITUTIONAL".to_string(),
                        reversibility: ax.reversibility.as_str().to_string(),
                        sensitivity: "public".to_string(),
                        omitted_clauses: 0,
                        valid_from: None,
                        review_due: false,
                        amended_by: Vec::new(),
                        conflicts_with: Vec::new(),
                        last_reviewed_at: None,
                        contest_status: None,
                    });
                }
            }
            Ok((default_doc, false)) => {
                if let Some(ref lock) = policy_lock_opt {
                    let ax_errs =
                        cortex_core::check_required_axioms(&lock.effective_controls, &default_doc);
                    if !ax_errs.is_empty() {
                        return StatelessCandidatesOutcome::PolicyTamper(format!(
                            "POLICY_TAMPER_DETECTED: {}",
                            ax_errs.join("; ")
                        ));
                    }
                }
            }
            Err(e) if policy_lock_opt.is_some() => {
                return StatelessCandidatesOutcome::PolicyTamper(format!(
                    "POLICY_TAMPER_DETECTED: constitution load failed: {e}"
                ));
            }
            Err(_) => {}
        }
    }
    if !loaded_constitution
        && let Some(ref lock) = policy_lock_opt
        && lock.constitution_blake3.is_some()
    {
        return StatelessCandidatesOutcome::PolicyTamper(
            "POLICY_TAMPER_DETECTED: locked `_genesis/constitution.yaml` missing".to_string(),
        );
    }

    // 2. Read BLAKE3-stamped `HUMAN_VERIFIED` ADRs (`docs/adr/*.md` and `_cortex/decisions/*.md`)
    // and verified `_cortex/adr_lifecycle.json` entries (fail closed on corrupt maintainers or ledger!).
    let mut raw_revoked = Vec::new();
    if matches!(verify_dir_chain_nofollow(ws, &["_genesis"]), Ok(true)) {
        match MaintainersRegistry::load_from_workspace_nofollow(ws) {
            Ok(Some(reg)) => {
                let now_iso = monotonic_iso8601_utc();
                let mut scan_state = OfflineAdrScanState::new();
                collect_stamped_adrs_in_dir(
                    ws,
                    &["docs", "adr"],
                    &reg,
                    policy_lock_opt.as_ref(),
                    &now_iso,
                    &mut scan_state,
                );
                collect_stamped_adrs_in_dir(
                    ws,
                    &["_cortex", "decisions"],
                    &reg,
                    policy_lock_opt.as_ref(),
                    &now_iso,
                    &mut scan_state,
                );
                match apply_offline_lifecycle_ledger(
                    ws,
                    &mut scan_state,
                    &reg,
                    policy_lock_opt.as_ref(),
                    &now_iso,
                ) {
                    Ok(revoked_list) => raw_revoked = revoked_list,
                    Err(tamper_msg) => return StatelessCandidatesOutcome::PolicyTamper(tamper_msg),
                }
                resolve_offline_amended_by(
                    &mut scan_state.active,
                    &reg,
                    policy_lock_opt.as_ref(),
                    &now_iso,
                );
                for adr in scan_state.active {
                    if !active_paths.is_empty()
                        && !cortex_core::retrieval::query_explicitly_mentions_uid(
                            query,
                            &adr.item.uid,
                        )
                        && cortex_core::evaluate_node_path_scope_with_excludes(
                            &adr.item.body,
                            &adr.exclude_path_globs,
                            active_paths,
                        )
                        .explicitly_excluded
                    {
                        continue;
                    }
                    candidates.push(adr.item);
                }
            }
            Ok(None) => {}
            Err(e) => {
                return StatelessCandidatesOutcome::PolicyTamper(format!(
                    "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
                ));
            }
        }
    }
    if candidates.is_empty() && raw_revoked.is_empty() {
        return StatelessCandidatesOutcome::Empty;
    }

    let recency_key = |item: &RecallNodeItem| {
        item.valid_from
            .as_deref()
            .and_then(cortex_core::util::parse_canonical_utc_sort_key)
    };

    if bootstrap_mode {
        // Language-agnostic session bootstrap: emit verified constitutional axioms first
        // (uid ASC), followed by verified stamped non-`local_only` ADRs (recency DESC, uid ASC),
        // plus up to 3 most recently deprecated ADRs from verified `_cortex/adr_lifecycle.json`.
        candidates.sort_by(|a, b| {
            let a_non_const = a.epistemic_status != "CONSTITUTIONAL";
            let b_non_const = b.epistemic_status != "CONSTITUTIONAL";
            a_non_const
                .cmp(&b_non_const)
                .then_with(|| {
                    if a_non_const {
                        recency_key(b).cmp(&recency_key(a))
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| a.uid.cmp(&b.uid))
        });
        candidates.truncate(8);
        raw_revoked.sort_by(|a, b| {
            let ka = cortex_core::util::parse_canonical_utc_sort_key(&a.updated_at);
            let kb = cortex_core::util::parse_canonical_utc_sort_key(&b.updated_at);
            kb.cmp(&ka).then_with(|| a.item.uid.cmp(&b.item.uid))
        });
        let revoked: Vec<RevokedDecisionItem> = raw_revoked
            .into_iter()
            .take(3)
            .map(|c| c.item)
            .collect();
        return StatelessCandidatesOutcome::Ready {
            active: candidates,
            revoked,
        };
    }

    let keywords = tokenize_query_keywords(query);
    let mut scored: Vec<(usize, RecallNodeItem)> = candidates
        .into_iter()
        .filter_map(|item| {
            let hits = count_keyword_hits(&item, &keywords);
            let is_const = item.epistemic_status == "CONSTITUTIONAL";
            (hits >= 1).then_some((hits * 4 + usize::from(is_const) * 2, item))
        })
        .collect();

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| recency_key(&b.1).cmp(&recency_key(&a.1)))
            .then_with(|| a.1.uid.cmp(&b.1.uid))
    });
    scored.truncate(8);
    let selected_active: Vec<RecallNodeItem> = scored.into_iter().map(|(_, item)| item).collect();

    let mut scored_revoked: Vec<(usize, String, RevokedDecisionItem)> = raw_revoked
        .into_iter()
        .filter_map(|cand| {
            let kw_hits = count_revoked_keyword_hits(&cand.item, &keywords);
            let uid_mentioned =
                cortex_core::retrieval::query_explicitly_mentions_uid(query, &cand.item.uid);
            let path_matched = !active_paths.is_empty()
                && !cand.path_globs.is_empty()
                && active_paths.iter().any(|ap| {
                    cand.path_globs
                        .iter()
                        .any(|g| cortex_core::critic::glob_matches_path(g, ap))
                });
            let score = kw_hits * 4 + usize::from(uid_mentioned) * 8 + usize::from(path_matched) * 4;
            (score >= 1).then_some((score, cand.updated_at, cand.item))
        })
        .collect();
    scored_revoked.sort_by(|a, b| {
        let ka = cortex_core::util::parse_canonical_utc_sort_key(&a.1);
        let kb = cortex_core::util::parse_canonical_utc_sort_key(&b.1);
        b.0.cmp(&a.0)
            .then_with(|| kb.cmp(&ka))
            .then_with(|| a.2.uid.cmp(&b.2.uid))
    });
    let selected_revoked: Vec<RevokedDecisionItem> = scored_revoked
        .into_iter()
        .take(3)
        .map(|(_, _, item)| item)
        .collect();

    if selected_active.is_empty() && selected_revoked.is_empty() {
        return StatelessCandidatesOutcome::Empty;
    }

    StatelessCandidatesOutcome::Ready {
        active: selected_active,
        revoked: selected_revoked,
    }
}

pub(super) fn resolve_workspace_namespace_readonly(workspace: &Path) -> String {
    if let Ok((_canon_root, token_path)) =
        cortex_core::ipc_auth::resolve_cortex_git_token_path(workspace)
        && let Ok(bound) = crate::ipc::resolve_logical_workspace_namespace(workspace, &token_path)
    {
        return bound;
    }
    let canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-ws-fallback-v3.3:");
    hasher.update(canon.to_string_lossy().as_bytes());
    let hex = hasher.finalize().to_hex();
    format!("ws:{}", &hex.as_str()[..32])
}

/// Apply `origin_trace_override` strictly as a monotonic downgrade on top of the OS-verified
/// [`GrantCallerIdentity`] (`ADR-0027`, `ADR-20261222-29EB87`).
///
/// An `UnverifiedOrphan` NEVER escalates to `SubagentReadOnlyOnly` via a caller-supplied trace,
/// and any reserved internal prefix fails closed to `RecallGrantsVisibility::None`.
pub(super) fn resolve_offline_recall_grants_visibility_for_caller(
    caller: GrantCallerIdentity,
    origin_trace_override: Option<&str>,
) -> (RecallGrantsVisibility, Option<String>) {
    let override_trimmed = origin_trace_override
        .map(str::trim)
        .filter(|val| !val.is_empty());

    match caller {
        GrantCallerIdentity::UnverifiedOrphan { reason } => (
            RecallGrantsVisibility::None,
            Some(format!("{UNVERIFIED_ANCESTRY_TRACE_PREFIX}{reason}")),
        ),
        GrantCallerIdentity::QuarantinedSubagent { origin_trace_id } => {
            let os_trimmed = origin_trace_id.trim();
            if os_trimmed.is_empty()
                || is_reserved_internal_trace_prefix(os_trimmed)
                || override_trimmed.is_some_and(is_reserved_internal_trace_prefix)
            {
                (
                    RecallGrantsVisibility::None,
                    Some(format!("{UNVERIFIED_ANCESTRY_TRACE_PREFIX}reserved_trace")),
                )
            } else {
                (
                    RecallGrantsVisibility::SubagentReadOnlyOnly,
                    Some(os_trimmed.to_string()),
                )
            }
        }
        GrantCallerIdentity::VerifiedHumanParent => match override_trimmed {
            None => (RecallGrantsVisibility::AllWorkspaceGrants, None),
            Some(trace) if is_reserved_internal_trace_prefix(trace) => (
                RecallGrantsVisibility::None,
                Some(RESERVED_CLIENT_TRACE.to_string()),
            ),
            Some(trace) => (
                RecallGrantsVisibility::SubagentReadOnlyOnly,
                Some(trace.to_string()),
            ),
        },
        GrantCallerIdentity::ReauthenticatedOrphanParent { attestation_id, .. } => {
            let att = attestation_id.trim();
            if att.is_empty() || is_reserved_internal_trace_prefix(att) {
                return (
                    RecallGrantsVisibility::None,
                    Some(format!("{UNVERIFIED_ANCESTRY_TRACE_PREFIX}unattested_orphan")),
                );
            }
            match override_trimmed {
                None => (
                    RecallGrantsVisibility::AllWorkspaceGrants,
                    Some(format!("{REAUTH_DEDUP_SCOPE_PREFIX}{att}")),
                ),
                Some(trace) if is_reserved_internal_trace_prefix(trace) => (
                    RecallGrantsVisibility::None,
                    Some(RESERVED_CLIENT_TRACE.to_string()),
                ),
                Some(trace) => (
                    RecallGrantsVisibility::SubagentReadOnlyOnly,
                    Some(format!("{REAUTH_SUBAGENT_DEDUP_SCOPE_PREFIX}{att}:{trace}")),
                ),
            }
        }
    }
}

/// Resolve 3-state `<active_grants>` visibility and OS-verified origin trace scope for stateless
/// offline recall (`ADR-0027`, `ADR-20261222-29EB87`), always evaluating OS ancestry first so an
/// unattested orphan can never escalate via client-supplied `origin_trace_override`.
pub(super) fn resolve_offline_recall_grants_visibility(
    grants_dir_opt: Option<&Path>,
    workspace_ns: &str,
    origin_trace_override: Option<&str>,
    now_unix: u64,
) -> (RecallGrantsVisibility, Option<String>) {
    let valid_grants_dir = grants_dir_opt
        .filter(|dir| matches!(crate::grants::verify_private_dir_strict(dir), Ok(true)));
    let caller =
        crate::grants::classify_current_process_for_grant_use(valid_grants_dir, workspace_ns, now_unix);
    resolve_offline_recall_grants_visibility_for_caller(caller, origin_trace_override)
}

pub(super) fn load_stateless_recall_grants_with_visibility(
    ws: &Path,
    session_id: Option<&str>,
    now_unix: u64,
    grants_dir_override: Option<&Path>,
    home_override: Option<&Path>,
    origin_trace_override: Option<&str>,
) -> (RecallGrantsVisibility, Option<String>, LoadedRecallGrants) {
    let grants_dir_owned = match grants_dir_override {
        Some(dir) => Some(dir.to_path_buf()),
        None => crate::grants::resolve_strict_grants_dir().ok(),
    };
    let ws_ns = resolve_workspace_namespace_readonly(ws);
    let (visibility, resolved_trace) = resolve_offline_recall_grants_visibility(
        grants_dir_owned.as_deref(),
        &ws_ns,
        origin_trace_override,
        now_unix,
    );
    if visibility == RecallGrantsVisibility::None {
        return (visibility, resolved_trace, LoadedRecallGrants::default());
    }
    let Some(grants_dir) = grants_dir_owned else {
        return (visibility, resolved_trace, LoadedRecallGrants::default());
    };
    let home_dir = home_override
        .map(Path::to_path_buf)
        .or_else(crate::commands::common::resolve_home_dir_opt);
    let loaded = load_recall_grants_for_workspace_with_visibility(
        &grants_dir,
        ws,
        &ws_ns,
        session_id,
        home_dir.as_deref(),
        now_unix,
        visibility,
    );
    (visibility, resolved_trace, loaded)
}

pub(super) type RenderedStatelessFallback = (String, Vec<String>, Vec<String>, Vec<String>);

pub(super) fn render_stateless_fallback_xml_with_report(
    candidates: Vec<RecallNodeItem>,
    revoked_decisions: Vec<RevokedDecisionItem>,
    active_grants: Vec<ActiveGrantItem>,
    query: &str,
    bootstrap_mode: bool,
) -> Option<RenderedStatelessFallback> {
    let nonce = generate_csprng_nonce_128().ok()?;
    let env_data = RecallEnvelopeData {
        active_nodes: candidates,
        revoked_decisions,
        active_grants,
        ..RecallEnvelopeData::default()
    };
    let budget = if bootstrap_mode {
        cortex_core::DEFAULT_HOOK_TOKEN_BUDGET
    } else {
        800
    };
    let query_opt = (!bootstrap_mode && !query.trim().is_empty()).then_some(query);
    let report =
        render_cortex_context_xml_with_report_for_query(&nonce, &env_data, budget, query_opt).ok()?;
    if report.rendered_active_uids.is_empty()
        && report.rendered_revoked_uids.is_empty()
        && report.rendered_grant_ids.is_empty()
    {
        return None;
    }
    Some((
        format!("{STATELESS_OFFLINE_BANNER}\n{}", report.xml),
        report.rendered_active_uids,
        report.rendered_revoked_uids,
        report.rendered_grant_ids,
    ))
}

/// Build a language-agnostic session-bootstrap offline XML snapshot (`0` SQLite opens, `O_NOFOLLOW`,
/// session-deduplicated) emitting verified constitutional axioms, stamped ADRs, and active grants.
pub fn build_stateless_offline_xml_bootstrap_deduped(
    workspace_root: &Path,
    session_key_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
) -> StatelessFallbackOutcome {
    dedup::build_stateless_offline_xml_fallback_deduped_mode(
        workspace_root,
        "",
        session_key_opt,
        compaction_epoch_opt,
        true,
    )
}

/// Build a compact `<cortex_context_<nonce>>` XML snapshot from `_genesis/constitution.yaml`,
/// verified stamped ADR `.md` files, and visibility-filtered active grants (`O_NOFOLLOW`, `0` SQLite opens).
pub fn build_stateless_offline_xml_fallback(workspace_root: &Path, query: &str) -> Option<String> {
    build_stateless_offline_xml_fallback_with_origin(workspace_root, query, None)
}

/// Build a compact `<cortex_context_<nonce>>` XML snapshot with an explicit `origin_trace_override`
/// so offline MCP callers enforce 3-state `<active_grants>` visibility (`ADR-0027`).
pub fn build_stateless_offline_xml_fallback_with_origin(
    workspace_root: &Path,
    query: &str,
    origin_trace_override: Option<&str>,
) -> Option<String> {
    let (candidates, revoked_decisions) = match collect_stateless_fallback_candidates(workspace_root, query) {
        StatelessCandidatesOutcome::PolicyTamper(reason) => {
            return Some(build_policy_tamper_warning_xml(&reason));
        }
        StatelessCandidatesOutcome::StrictlyLocalSuppressed => {
            return Some(crate::commands::hooks_common::build_strictly_local_suppressed_notice_xml());
        }
        StatelessCandidatesOutcome::Ready { active, revoked } => (active, revoked),
        StatelessCandidatesOutcome::Empty => (Vec::new(), Vec::new()),
    };
    let now_unix = crate::grants::current_unix_secs();
    let (_visibility, _resolved_trace, grants) = load_stateless_recall_grants_with_visibility(
        workspace_root,
        None,
        now_unix,
        None,
        None,
        origin_trace_override,
    );
    if candidates.is_empty() && revoked_decisions.is_empty() && grants.active.is_empty() {
        return None;
    }
    render_stateless_fallback_xml_with_report(
        candidates,
        revoked_decisions,
        grants.active,
        query,
        false,
    )
    .map(|(xml, _, _, _)| xml)
}

#[cfg(test)]
#[path = "tests.rs"]
mod p2_policy_tests;