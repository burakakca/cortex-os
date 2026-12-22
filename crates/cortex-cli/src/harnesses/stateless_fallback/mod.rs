//! Stateless Read-Only Offline XML Fallback (`D3`, `GAP-08`).
//!
//! Reads `_genesis/constitution.yaml` and BLAKE3-stamped `docs/adr/*.md` / `_cortex/decisions/*.md`
//! directly from disk via `O_NOFOLLOW` (`0` SQLite, `0` models) when `cortex serve` is offline.

#![forbid(unsafe_code)]

mod dedup;
mod step_fast_path;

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
pub use step_fast_path::{
    check_pre_invocation_step_fast_path, commit_pre_invocation_step_fast_path,
    evaluate_pre_invocation_step_fast_path, StepFastPathDecision,
};

use crate::adr::split_markdown_frontmatter;
use crate::grants::GrantCallerIdentity;
use crate::harnesses::io_safe::{read_regular_utf8_nofollow, verify_dir_chain_nofollow};
use crate::ipc::constant_time_eq;
use crate::ipc::peer_process::is_reserved_internal_trace_prefix;
use crate::serve::monotonic_iso8601_utc;
use crate::serve::rpc_handlers::UNVERIFIED_ANCESTRY_TRACE_PREFIX;
use crate::xml_envelope::{
    ActiveGrantItem, LoadedRecallGrants, RecallEnvelopeData, RecallGrantsVisibility,
    RecallNodeItem, generate_csprng_nonce_128, load_recall_grants_for_workspace_with_visibility,
    render_cortex_context_xml_with_report_for_query,
};
use cortex_core::{
    adr_frontmatter_signing_digest, effective_quorum_floor, extract_path_globs_from_text,
    parse_markdown_adr, verify_adr_signatures_against_policy, verify_policy_lock_nofollow,
    Constitution, DecisionScopeTarget, EpistemicStatus, MaintainersRegistry, PolicyLockfile,
    Reversibility, Sensitivity,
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

fn verify_stamped_adr_markdown_with_policy(
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
    raw: &str,
    fallback_stem: &str,
) -> Option<RecallNodeItem> {
    let (_, raw_body_after_fm) = split_markdown_frontmatter(raw);
    let parsed = parse_markdown_adr(raw).ok()?;
    let stamp = parsed
        .frontmatter
        .cortex_stamp
        .as_deref()
        .or(parsed.frontmatter.stamped_blake3.as_deref())
        .map(str::trim)
        .filter(|s| s.len() == 64)?;
    let stamp_lower = stamp.to_ascii_lowercase();

    let canonical_body = raw_body_after_fm.trim();
    let hash_canonical = blake3::hash(canonical_body.as_bytes()).to_hex();
    let hash_parsed = blake3::hash(parsed.body.trim().as_bytes()).to_hex();
    let hash_trimmed_start = blake3::hash(raw_body_after_fm.trim_start_matches(['\r', '\n']).as_bytes()).to_hex();
    if !constant_time_eq(stamp_lower.as_bytes(), hash_canonical.as_str().as_bytes())
        && !constant_time_eq(stamp_lower.as_bytes(), hash_parsed.as_str().as_bytes())
        && !constant_time_eq(stamp_lower.as_bytes(), hash_trimmed_start.as_str().as_bytes())
    {
        return None;
    }

    // Always reject `Constitutional` and `Provisional` in Markdown ADRs; axioms come strictly from `_genesis/constitution.yaml`.
    let status = parsed.frontmatter.epistemic_status?;
    if status != EpistemicStatus::HumanVerified {
        return None;
    }
    let sens = parsed.frontmatter.sensitivity.unwrap_or(Sensitivity::LocalOnly);
    if sens == Sensitivity::LocalOnly { return None; } // Fail-closed `cloud_llm` privacy wall (`H12`).

    let has_any_sig = parsed
        .frontmatter
        .cortex_sig
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !parsed.frontmatter.cortex_sigs.is_empty();
    if !has_any_sig {
        return None;
    }

    let uid = parsed.frontmatter.uid.clone().filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("ADR-{}", fallback_stem.to_ascii_uppercase()));

    // Fail closed (`#39`, `ADR-0004`): evaluate multi-sig `cortex_sigs` + legacy `cortex_sig`,
    // RBAC scopes, `required_roles`, `veto_roles` (deny-overrides-allow), and `policy.lock.json`
    // quorum floor at the trusted UTC clock (`now_iso`).
    let frontmatter_globs = if !parsed.frontmatter.path_globs.is_empty() {
        parsed.frontmatter.path_globs.clone()
    } else {
        parsed
            .raw_frontmatter_yaml
            .as_deref()
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let is_constitutional =
        parsed.frontmatter.epistemic_status == Some(EpistemicStatus::Constitutional)
            || parsed.frontmatter.node_type == Some(cortex_core::NodeType::Axiom)
            || parsed
                .frontmatter
                .risk_tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case("constitutional"));
    let is_high_risk = is_constitutional
        || parsed.frontmatter.node_type == Some(cortex_core::NodeType::Axiom)
        || parsed
            .frontmatter
            .reversibility
            .unwrap_or(Reversibility::OneWayDoor)
            == Reversibility::OneWayDoor;
    let lock_quorum_floor = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, is_high_risk))
        .unwrap_or(1);
    let target = DecisionScopeTarget {
        path_globs: &frontmatter_globs,
        risk_tags: &parsed.frontmatter.risk_tags,
        is_high_risk,
        is_constitutional,
    };
    let bound_digest = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp_lower);
    let audit = verify_adr_signatures_against_policy(
        reg,
        &uid,
        &bound_digest,
        parsed.frontmatter.cortex_sig.as_deref(),
        parsed.frontmatter.cortex_signer.as_deref(),
        &parsed.frontmatter.cortex_sigs,
        &target,
        lock_quorum_floor,
        now_iso,
    );
    if !audit.verdict.is_approved() {
        return None;
    }

    let title = parsed.frontmatter.title.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
        parsed.body.lines().find_map(|l| l.trim().strip_prefix("# ")).unwrap_or(&uid).to_string()
    });
    let rev = parsed.frontmatter.reversibility
        .map(|r| r.as_str().to_string())
        .unwrap_or_else(|| "one_way_door".to_string());

    Some(RecallNodeItem {
        uid,
        node_type: "Decision".to_string(),
        title,
        body: parsed.body.trim().to_string(),
        epistemic_status: status.as_str().to_string(),
        reversibility: rev,
        sensitivity: sens.as_str().to_string(),
        omitted_clauses: 0,
    })
}

fn collect_stamped_adrs_in_dir(
    ws: &Path,
    rel: &[&str],
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
    out: &mut Vec<RecallNodeItem>,
) {
    if !matches!(verify_dir_chain_nofollow(ws, rel), Ok(true)) { return; }
    let dir = rel.iter().fold(ws.to_path_buf(), |p, seg| p.join(seg));
    let Ok(entries) = fs::read_dir(&dir) else { return };
    let mut md_paths: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        })
        .collect();
    md_paths.sort();

    for path in md_paths.into_iter().take(64) {
        if let Ok(raw) = read_regular_utf8_nofollow(&path, 256 * 1024, "stateless ADR") {
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("adr");
            if let Some(item) = verify_stamped_adr_markdown_with_policy(
                reg,
                policy_lock_opt,
                now_iso,
                &raw,
                stem,
            ) {
                out.push(item);
            }
        }
    }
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
    Ready(Vec<RecallNodeItem>),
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

    // 2. Read BLAKE3-stamped `HUMAN_VERIFIED` ADRs (`docs/adr/*.md` and `_cortex/decisions/*.md`).
    if matches!(verify_dir_chain_nofollow(ws, &["_genesis"]), Ok(true))
        && let Ok(Some(reg)) = MaintainersRegistry::load_from_workspace_nofollow(ws)
    {
        let now_iso = monotonic_iso8601_utc();
        collect_stamped_adrs_in_dir(
            ws,
            &["docs", "adr"],
            &reg,
            policy_lock_opt.as_ref(),
            &now_iso,
            &mut candidates,
        );
        collect_stamped_adrs_in_dir(
            ws,
            &["_cortex", "decisions"],
            &reg,
            policy_lock_opt.as_ref(),
            &now_iso,
            &mut candidates,
        );
    }
    if candidates.is_empty() {
        return StatelessCandidatesOutcome::Empty;
    }

    if bootstrap_mode {
        // Language-agnostic session bootstrap: emit verified constitutional axioms first,
        // followed by verified stamped non-`local_only` ADRs up to 8 total items.
        candidates.sort_by(|a, b| {
            (a.epistemic_status != "CONSTITUTIONAL")
                .cmp(&(b.epistemic_status != "CONSTITUTIONAL"))
                .then_with(|| a.uid.cmp(&b.uid))
        });
        candidates.truncate(8);
        return StatelessCandidatesOutcome::Ready(candidates);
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
    if scored.is_empty() {
        return StatelessCandidatesOutcome::Empty;
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.uid.cmp(&b.1.uid)));
    scored.truncate(8);

    // Canonicalize selected candidates by `uid` so ordering never oscillates across turns.
    let mut selected: Vec<RecallNodeItem> = scored.into_iter().map(|(_, item)| item).collect();
    selected.sort_by(|a, b| a.uid.cmp(&b.uid));
    StatelessCandidatesOutcome::Ready(selected)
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
        GrantCallerIdentity::VerifiedHumanParent
        | GrantCallerIdentity::ReauthenticatedOrphanParent { .. } => match override_trimmed {
            None => (RecallGrantsVisibility::AllWorkspaceGrants, None),
            Some(trace) if is_reserved_internal_trace_prefix(trace) => (
                RecallGrantsVisibility::None,
                Some(format!(
                    "{UNVERIFIED_ANCESTRY_TRACE_PREFIX}reserved_client_trace"
                )),
            ),
            Some(trace) => (
                RecallGrantsVisibility::SubagentReadOnlyOnly,
                Some(trace.to_string()),
            ),
        },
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
        .or_else(crate::commands::common::resolve_home_dir_opt)
        .or_else(|| cortex_sys::uid::home_dir_for_uid(crate::ipc::current_euid()));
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

pub(super) fn render_stateless_fallback_xml_with_report(
    candidates: Vec<RecallNodeItem>,
    active_grants: Vec<ActiveGrantItem>,
    query: &str,
    bootstrap_mode: bool,
) -> Option<(String, Vec<String>, Vec<String>)> {
    let nonce = generate_csprng_nonce_128().ok()?;
    let env_data = RecallEnvelopeData {
        active_nodes: candidates,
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
    if report.rendered_active_uids.is_empty() && report.rendered_grant_ids.is_empty() {
        return None;
    }
    Some((
        format!("{STATELESS_OFFLINE_BANNER}\n{}", report.xml),
        report.rendered_active_uids,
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
    let candidates = match collect_stateless_fallback_candidates(workspace_root, query) {
        StatelessCandidatesOutcome::PolicyTamper(reason) => {
            return Some(build_policy_tamper_warning_xml(&reason));
        }
        StatelessCandidatesOutcome::StrictlyLocalSuppressed => {
            return Some(crate::commands::hooks_common::build_strictly_local_suppressed_notice_xml());
        }
        StatelessCandidatesOutcome::Ready(items) => items,
        StatelessCandidatesOutcome::Empty => Vec::new(),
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
    if candidates.is_empty() && grants.active.is_empty() {
        return None;
    }
    render_stateless_fallback_xml_with_report(candidates, grants.active, query, false)
        .map(|(xml, _, _)| xml)
}

#[cfg(test)]
mod p2_policy_tests {
    use super::*;
    use crate::adr::{stamp_markdown_document_with_sig, veto_markdown_document};
    use cortex_core::{
        compute_policy_lock, write_policy_lock_nofollow, PolicyControls, PolicyTemplateKind,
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

        // `H12`: Omitting `sensitivity:` MUST default to `local_only` and be excluded fail-closed!
        let nosens_body = "Omitted sensitivity must fail closed as local_only.";
        let nosens_hash = blake3::hash(nosens_body.as_bytes()).to_hex().to_string();
        let nosens_draft = format!(
            "---\nuid: ADR-OFF-NOSENS\ntitle: Secret Default\nreversibility: two_way_door\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {nosens_hash}\n---\n\n{nosens_body}\n"
        );
        let parsed_nosens = parse_markdown_adr(&nosens_draft).unwrap();
        assert!(parsed_nosens.frontmatter.sensitivity.is_none());
        let bound_nosens =
            adr_frontmatter_signing_digest(&parsed_nosens.frontmatter, &nosens_hash);
        let sig_a = cortex_core::sign_adr_ssh_keygen(&alice_k, "ADR-OFF-NOSENS", &bound_nosens)
            .unwrap();
        let sig_b =
            cortex_core::sign_adr_ssh_keygen(&bob_k, "ADR-OFF-NOSENS", &bound_nosens).unwrap();
        let nosens_signed = format!(
            "---\nuid: ADR-OFF-NOSENS\ntitle: Secret Default\nreversibility: two_way_door\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {nosens_hash}\ncortex_sigs:\n  - signer: alice-sec\n    sig: |\n      {}\n  - signer: bob-arch\n    sig: |\n      {}\n---\n\n{nosens_body}\n",
            sig_a.replace('\n', "\n      "),
            sig_b.replace('\n', "\n      "),
        );
        fs::write(ws.join("docs/adr/ADR-OFF-NOSENS.md"), &nosens_signed).unwrap();
        assert!(
            build_stateless_offline_xml_fallback(&ws, "Secret Default").is_none(),
            "H12: ADR omitting sensitivity must default to LocalOnly and OOD ADR-OFF-1 must abstain"
        );
        let xml_no_sens =
            build_stateless_offline_xml_fallback(&ws, "Secret Default auth session tokens")
                .expect("xml still returns ADR-OFF-1");
        assert!(xml_no_sens.contains("ADR-OFF-1"));
        assert!(
            !xml_no_sens.contains("ADR-OFF-NOSENS"),
            "H12: ADR omitting sensitivity must default to LocalOnly and be excluded"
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

        let xml = build_stateless_offline_xml_fallback(&ws, "UNIQUE_AXIOM_SHOULD_NOT_INJECT_ON_TAMPER")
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
        let tmp = std::env::temp_dir().join(format!(
            "cx-stateless-bootstrap-{}",
            std::process::id()
        ));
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

        // 4. `strictly_local` lock without a verified local endpoint emits ONLY the H7 suppression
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
        //    and fail closed to None on reserved internal prefixes (`__reauth__:`, `__reauth_sub__:`,
        //    `__unverified_ancestry__:`).
        for parent_caller in [
            GrantCallerIdentity::VerifiedHumanParent,
            GrantCallerIdentity::ReauthenticatedOrphanParent {
                attestation_id: "REAUTH-01".to_string(),
                workspace_ns: "ws:test0000000000000000000000000000".to_string(),
            },
        ] {
            assert_eq!(
                resolve_offline_recall_grants_visibility_for_caller(parent_caller.clone(), None),
                (RecallGrantsVisibility::AllWorkspaceGrants, None)
            );
            assert_eq!(
                resolve_offline_recall_grants_visibility_for_caller(
                    parent_caller.clone(),
                    Some("sub-legit")
                ),
                (
                    RecallGrantsVisibility::SubagentReadOnlyOnly,
                    Some("sub-legit".to_string())
                )
            );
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
}