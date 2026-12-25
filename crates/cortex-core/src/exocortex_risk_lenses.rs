//! Repo-grounded Structural Risk Lenses for `cortex_steelman_challenge`.
//!
//! Zero static third-party framework/manifest lists and zero natural-language keyword lexicons:
//! - **Protected Policy Path Lens (`LENS-PROTECTED-PATH`):** Classifies `changed_files` strictly
//!   through CORTEX-OS's authoritative 4-tier path SSOT (`grants::tiers` + workspace
//!   `policy.lock.json` `RepoPathPolicy`), flagging Tier-1 governance invariants, Tier-2A
//!   workflow/custom protected paths, and Tier-2B secret paths while redacting sensitive paths
//!   under non-local egress.
//! - **SCIP High Caller Fanout Lens (`LENS-SCIP-FANOUT`):** Queries `cortex_code.sqlite`
//!   (`scip_relationships` joined to `scip_symbols`) restricted strictly to
//!   Type/Module/Function/Method kinds within `(namespace, effective_egress)` and reports real
//!   external incoming callers when fanout crosses threshold.

#![forbid(unsafe_code)]

use crate::exocortex_cognitive::SteelmanChallengeResponse;
use crate::grants::{GrantTier, OperationKind, classify_raw_rel_segments_for_op};
use crate::ipc_auth::validate_scip_relative_path;
use crate::path_policy_glob::RepoPathPolicy;
use crate::retrieval::normalize_retrieval_egress;
use crate::scip_prune::is_sensitive_scip_document_path;
use rusqlite::{Connection, params};
use std::collections::{BTreeSet, HashSet};
use std::time::Instant;

/// Minimum distinct external incoming caller files to trigger `LENS-SCIP-FANOUT`.
pub const SCIP_FANOUT_MIN_CALLER_FILES: usize = 3;
/// Minimum distinct external incoming Type/Module/Function/Method callers to trigger `LENS-SCIP-FANOUT`.
pub const SCIP_FANOUT_MIN_CALLER_SYMBOLS: usize = 5;
/// Maximum sample paths displayed per structural lens line.
const MAX_SAMPLE_PATHS: usize = 3;
/// Canonical prefix used to replace/deduplicate protected-path alerts across callers.
pub(crate) const PROTECTED_PATH_BLIND_SPOT_PREFIX: &str = "[Risk Lens: Protected Policy Path]";
/// Canonical prefix used to deduplicate SCIP fanout alerts across callers.
pub(crate) const SCIP_FANOUT_BLIND_SPOT_PREFIX: &str = "[Risk Lens: High SCIP Caller Fanout]";

const SQL_SCIP_FANOUT_INCOMING: &str = "SELECT r.src_file_path, r.src_symbol,
        COALESCE(src.display_name, r.src_symbol) AS src_display
     FROM scip_relationships r
     JOIN scip_symbols src
       ON src.namespace = r.namespace
      AND src.file_path = r.src_file_path
      AND src.symbol = r.src_symbol
     JOIN scip_symbols dst
       ON dst.namespace = r.namespace
      AND dst.file_path = r.dst_file_path
      AND dst.symbol = r.dst_symbol
     WHERE r.namespace = ?1
       AND r.dst_file_path = ?2
       AND src.kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','Module','Namespace','Package','Object','StaticMethod',
         'TraitMethod','AbstractMethod','ExtensionMethod','SingletonMethod'
       )
       AND dst.kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','Module','Namespace','Package','Object','StaticMethod',
         'TraitMethod','AbstractMethod','ExtensionMethod','SingletonMethod'
       )
       AND (?3 = 'strictly_local' OR (
           src.sensitivity IN ('public', 'shareable')
           AND dst.sensitivity IN ('public', 'shareable')
       ))
     ORDER BY r.src_file_path ASC, r.src_symbol ASC
     LIMIT 128";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RiskLensOutcome {
    pub lens_ids: Vec<&'static str>,
    pub blind_spots: Vec<String>,
    pub escalates_rationale: bool,
    pub primary_rubric_anchor: Option<(String, String, String)>,
}

fn sanitize_path_for_display(raw: &str, effective_egress: &str, redact_sensitive: bool) -> String {
    let norm = raw.trim().replace('\\', "/");
    let has_parent = norm.split('/').any(|s| s == "..");
    if effective_egress != "strictly_local" && (redact_sensitive || has_parent) {
        return "<redacted-sensitive-path>".to_string();
    }
    let mut clean = String::with_capacity(norm.len().min(160));
    for ch in norm.chars().take(160) {
        if ch.is_control()
            || ch == '`'
            || matches!(
                ch as u32,
                0x061C
                    | 0x200B..=0x200F
                    | 0x2028..=0x202E
                    | 0x2060..=0x206F
                    | 0xFEFF
                    | 0xE0000..=0xE0FFF
            )
        {
            clean.push(if ch == '`' { '\'' } else { '?' });
        } else {
            clean.push(ch);
        }
    }
    if clean.is_empty() {
        "<empty-path>".to_string()
    } else {
        clean
    }
}

fn format_sample_list(items: &[String]) -> String {
    let shown: Vec<&str> = items.iter().take(MAX_SAMPLE_PATHS).map(String::as_str).collect();
    let extra = items.len().saturating_sub(shown.len());
    if extra > 0 {
        format!("{} (+{extra} more)", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

/// Classify wildcard `draft_path_globs` against built-in protected directory roots and
/// workflow/secret patterns when evaluating Steelman protected-path risk lenses.
fn draft_glob_matches_builtin_protected(pat: &str) -> Option<GrantTier> {
    let norm = pat.trim().replace('\\', "/");
    let stripped = norm.trim_start_matches("./").trim_start_matches('/');
    let segs: Vec<&str> = stripped
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() {
        return None;
    }
    if segs.len() == 1 && matches!(segs[0], "**" | "*") {
        return Some(GrantTier::Tier1CortexInvariant);
    }
    let first = segs[0].to_ascii_lowercase();
    if matches!(
        first.as_str(),
        ".cortex"
            | "_cortex"
            | "_genesis"
            | ".agents"
            | ".claude"
            | ".cursor"
            | ".opencode"
            | ".pi"
            | ".gemini"
            | ".container-use"
            | ".git"
    ) {
        return Some(GrantTier::Tier1CortexInvariant);
    }
    if segs.iter().any(|s| {
        let low = s.to_ascii_lowercase();
        low == ".env" || low.starts_with(".env.") || low.starts_with(".env*")
    }) {
        return Some(GrantTier::Tier2SensitiveBreakGlass);
    }
    if segs.windows(2).any(|w| {
        w[0].eq_ignore_ascii_case(".github")
            && (w[1].eq_ignore_ascii_case("workflows") || w[1].contains('*'))
    }) {
        return Some(GrantTier::Tier2Grantable);
    }
    None
}

/// Evaluate authoritative repo-policy protected path classification (`grants::tiers` +
/// `RepoPathPolicy` from `policy.lock.json`) over literal `changed_files` and optional wildcard
/// `draft_path_globs` in a single merged pass.
pub fn evaluate_protected_path_risk_lens_with_globs(
    changed_files: &[String],
    draft_path_globs: &[String],
    effective_egress: &str,
    repo_path_policy: &RepoPathPolicy,
) -> RiskLensOutcome {
    let egress = normalize_retrieval_egress(effective_egress);
    let mut out = RiskLensOutcome::default();
    let mut protected_paths: Vec<String> = Vec::new();

    for raw in changed_files {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = trimmed.replace('\\', "/");
        let mut stripped = norm.as_str();
        while let Some(rest) = stripped.strip_prefix("./") {
            stripped = rest;
        }
        let write_tier =
            classify_raw_rel_segments_for_op(stripped, &[], repo_path_policy, OperationKind::Write);
        let read_tier =
            classify_raw_rel_segments_for_op(stripped, &[], repo_path_policy, OperationKind::Read);
        if matches!(
            write_tier,
            GrantTier::Tier1CortexInvariant
                | GrantTier::Tier2Grantable
                | GrantTier::Tier2SensitiveBreakGlass
        ) {
            let is_sensitive = write_tier == GrantTier::Tier2SensitiveBreakGlass
                || read_tier != GrantTier::NormalWorkspace
                || is_sensitive_scip_document_path(stripped);
            let display_path = sanitize_path_for_display(stripped, egress, is_sensitive);
            if !protected_paths.contains(&display_path) {
                protected_paths.push(display_path);
            }
        }
    }

    for raw_glob in draft_path_globs {
        let crate::adr_health::GlobExpansion::Patterns(pats) =
            crate::adr_health::expand_normalized_glob(raw_glob)
        else {
            continue;
        };
        for pat in pats {
            let write_tier =
                classify_raw_rel_segments_for_op(&pat, &[], repo_path_policy, OperationKind::Write);
            let read_tier =
                classify_raw_rel_segments_for_op(&pat, &[], repo_path_policy, OperationKind::Read);
            let custom_overlap = repo_path_policy.glob_matches_custom_target(&[], &pat);
            let builtin_overlap = draft_glob_matches_builtin_protected(&pat);
            let matched_tier = if matches!(
                write_tier,
                GrantTier::Tier1CortexInvariant
                    | GrantTier::Tier2Grantable
                    | GrantTier::Tier2SensitiveBreakGlass
            ) {
                Some(write_tier)
            } else if let Some(t) = builtin_overlap {
                Some(t)
            } else if custom_overlap {
                Some(GrantTier::Tier1CortexInvariant)
            } else {
                None
            };
            if let Some(tier) = matched_tier {
                let is_sensitive = tier == GrantTier::Tier2SensitiveBreakGlass
                    || read_tier != GrantTier::NormalWorkspace
                    || is_sensitive_scip_document_path(&pat);
                let display_path = sanitize_path_for_display(&pat, egress, is_sensitive);
                if !protected_paths.contains(&display_path) {
                    protected_paths.push(display_path);
                }
            }
        }
    }

    if !protected_paths.is_empty() {
        let sample = format_sample_list(&protected_paths);
        out.lens_ids.push("LENS-PROTECTED-PATH");
        out.escalates_rationale = true;
        out.blind_spots.push(format!(
            "{PROTECTED_PATH_BLIND_SPOT_PREFIX} Touched workspace policy-protected Tier-1/2A/2B path(s) `{sample}` — verify fail-closed governance, grant scope, and least-privilege isolation."
        ));
        out.primary_rubric_anchor = Some((
            "Protected Policy Boundary".to_string(),
            format!("What governance, trust, or isolation invariant could regress across `{sample}`?"),
            format!("Policy-protected path: {sample}"),
        ));
    }

    out
}

/// Evaluate authoritative repo-policy protected path classification (`grants::tiers` +
/// `RepoPathPolicy` from `policy.lock.json`) over `changed_files`.
pub fn evaluate_protected_path_risk_lens(
    changed_files: &[String],
    effective_egress: &str,
    repo_path_policy: &RepoPathPolicy,
) -> RiskLensOutcome {
    evaluate_protected_path_risk_lens_with_globs(
        changed_files,
        &[],
        effective_egress,
        repo_path_policy,
    )
}

/// Upgrade an assembled [`SteelmanChallengeResponse`] with workspace-custom `policy.lock.json`
/// `RepoPathPolicy` tiers over both literal `changed_files` and wildcard `draft_path_globs`
/// in a single merged pass (replacing any default-tier protected-path alert idempotently).
pub fn apply_repo_policy_protected_path_lens_with_globs(
    resp: &mut SteelmanChallengeResponse,
    changed_files: &[String],
    draft_path_globs: &[String],
    effective_egress: &str,
    repo_path_policy: &RepoPathPolicy,
) {
    if changed_files.is_empty() && draft_path_globs.is_empty() {
        return;
    }
    let outcome = evaluate_protected_path_risk_lens_with_globs(
        changed_files,
        draft_path_globs,
        effective_egress,
        repo_path_policy,
    );
    if outcome.blind_spots.is_empty() {
        return;
    }
    resp.risk_lens_blind_spots
        .retain(|s| !s.starts_with(PROTECTED_PATH_BLIND_SPOT_PREFIX));
    for spot in outcome.blind_spots {
        resp.risk_lens_blind_spots.push(spot);
    }
    if outcome.escalates_rationale {
        resp.requires_explicit_rationale = true;
    }
}

/// Upgrade an assembled [`SteelmanChallengeResponse`] with workspace-custom `policy.lock.json`
/// `RepoPathPolicy` tiers (replacing any default-tier protected-path alert idempotently).
pub fn apply_repo_policy_protected_path_lens(
    resp: &mut SteelmanChallengeResponse,
    changed_files: &[String],
    effective_egress: &str,
    repo_path_policy: &RepoPathPolicy,
) {
    apply_repo_policy_protected_path_lens_with_globs(
        resp,
        changed_files,
        &[],
        effective_egress,
        repo_path_policy,
    );
}

/// Evaluate kind-filtered, deterministically ordered SCIP 1-hop incoming-caller fanout on
/// `code_conn` strictly within `(namespace, effective_egress)` and return a formatted
/// `LENS-SCIP-FANOUT` blind spot when caller fanout meets or exceeds thresholds.
pub fn evaluate_scip_fanout_risk_lens(
    code_conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    changed_files: &[String],
    deadline: Option<Instant>,
) -> rusqlite::Result<Option<String>> {
    evaluate_scip_fanout_risk_lens_bounded(
        code_conn,
        namespace,
        effective_egress,
        changed_files,
        deadline,
    )
    .map(|(alert, _)| alert)
}

/// Bounded variant of [`evaluate_scip_fanout_risk_lens`] that installs a
/// [`crate::db::code_search_store::SqliteDeadlineGuard`] for direct callers and returns
/// `(alert_opt, degraded_cause)`.
pub fn evaluate_scip_fanout_risk_lens_bounded(
    code_conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    changed_files: &[String],
    deadline: Option<Instant>,
) -> rusqlite::Result<(Option<String>, Option<&'static str>)> {
    if changed_files.is_empty() {
        return Ok((None, None));
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok((None, Some("steelman_fanout_timeout")));
    }
    let _guard = crate::db::code_search_store::SqliteDeadlineGuard::install(code_conn, deadline);
    evaluate_scip_fanout_risk_lens_guarded(
        code_conn,
        namespace,
        effective_egress,
        changed_files,
        deadline,
    )
}

/// Internal fanout evaluator for callers that already hold an active outer
/// [`crate::db::code_search_store::SqliteDeadlineGuard`] on `code_conn`.
pub(crate) fn evaluate_scip_fanout_risk_lens_guarded(
    code_conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    changed_files: &[String],
    deadline: Option<Instant>,
) -> rusqlite::Result<(Option<String>, Option<&'static str>)> {
    if changed_files.is_empty() {
        return Ok((None, None));
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok((None, Some("steelman_fanout_timeout")));
    }
    let egress = normalize_retrieval_egress(effective_egress);
    let allow_sensitive = egress == "strictly_local";

    let mut clean_files: Vec<String> = Vec::new();
    let mut clean_set: HashSet<String> = HashSet::new();
    for raw in changed_files {
        let mut norm = raw.trim().replace('\\', "/");
        while let Some(rest) = norm.strip_prefix("./") {
            norm = rest.to_string();
        }
        if !norm.is_empty()
            && validate_scip_relative_path(&norm).is_ok()
            && (allow_sensitive || !is_sensitive_scip_document_path(&norm))
            && clean_set.insert(norm.clone())
        {
            clean_files.push(norm);
        }
    }
    if clean_files.is_empty() {
        return Ok((None, None));
    }

    let classify_transient = |err: &rusqlite::Error| -> Option<&'static str> {
        if crate::db::code_search_store::is_sqlite_interrupted(err) {
            Some("steelman_fanout_timeout")
        } else if crate::db::code_search_store::is_sqlite_busy_or_locked(err) {
            Some("steelman_fanout_busy")
        } else {
            None
        }
    };

    let mut stmt = match code_conn.prepare_cached(SQL_SCIP_FANOUT_INCOMING) {
        Ok(s) => s,
        Err(err) => {
            if let Some(cause) = classify_transient(&err) {
                return Ok((None, Some(cause)));
            }
            return Err(err);
        }
    };
    let mut caller_files: BTreeSet<String> = BTreeSet::new();
    let mut caller_syms: BTreeSet<(String, String)> = BTreeSet::new();
    let mut samples: Vec<String> = Vec::new();
    let mut seen_samples: HashSet<(String, String)> = HashSet::new();
    let mut degraded_cause: Option<&'static str> = None;

    'files: for cf in clean_files.iter().take(32) {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            degraded_cause = Some("steelman_fanout_timeout");
            break;
        }
        let rows = match stmt.query_map(params![namespace, cf, egress], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            Ok(it) => it,
            Err(err) => {
                if let Some(cause) = classify_transient(&err) {
                    degraded_cause = Some(cause);
                    break 'files;
                }
                return Err(err);
            }
        };
        for row in rows {
            let (src_file, src_sym, src_dn) = match row {
                Ok(v) => v,
                Err(err) => {
                    if let Some(cause) = classify_transient(&err) {
                        degraded_cause = Some(cause);
                        break 'files;
                    }
                    return Err(err);
                }
            };
            if clean_set.contains(&src_file)
                || src_file == "<external>"
                || (!allow_sensitive && is_sensitive_scip_document_path(&src_file))
            {
                continue;
            }
            caller_files.insert(src_file.clone());
            caller_syms.insert((src_file.clone(), src_sym));
            if samples.len() < MAX_SAMPLE_PATHS
                && seen_samples.insert((src_file.clone(), src_dn.clone()))
            {
                let safe_dn = sanitize_path_for_display(&src_dn, egress, false);
                let safe_file = sanitize_path_for_display(&src_file, egress, false);
                samples.push(format!("`{safe_dn}` (`{safe_file}`)"));
            }
        }
    }

    let alert = if caller_files.len() >= SCIP_FANOUT_MIN_CALLER_FILES
        || caller_syms.len() >= SCIP_FANOUT_MIN_CALLER_SYMBOLS
    {
        Some(format!(
            "{SCIP_FANOUT_BLIND_SPOT_PREFIX} Touched file(s) have {} incoming Type/Function caller(s) across {} external file(s) (e.g. {}) — verify downstream contract compatibility before merge.",
            caller_syms.len(),
            caller_files.len(),
            samples.join(", ")
        ))
    } else {
        None
    };
    Ok((alert, degraded_cause))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{upsert_scip_relationship_for_namespace, upsert_scip_symbol_for_namespace};
    use crate::exocortex::Constitution;
    use crate::exocortex_cognitive::{
        SteelmanRequest, execute_steelman_challenge_for_paths_with_head_at,
    };
    use crate::policy_ratchet::PolicyControls;
    use crate::rcu::RcuIndex;
    use crate::retrieval::QueryLruCache;
    use crate::schema::{Reversibility, ScipRelationship, ScipSymbol, Sensitivity};
    use crate::tensor::DeterministicEmbedder;
    use crate::{SqlitePool, active_quant_profile_id};

    #[test]
    fn protected_path_lens_enforces_builtin_and_custom_repo_policy_tiers_and_redacts_secrets() {
        // Normal workspace paths never escalate.
        let benign = evaluate_protected_path_risk_lens(
            &[
                "src/components/Sidebar.tsx".to_string(),
                "Cargo.toml".to_string(),
                "package.json".to_string(),
            ],
            "cloud_llm",
            &RepoPathPolicy::empty(),
        );
        assert!(!benign.escalates_rationale);
        assert!(benign.blind_spots.is_empty());

        // Built-in Tier-2A workflow triggers escalation cleanly.
        let wf = evaluate_protected_path_risk_lens(
            &[".github/workflows/deploy.yml".to_string()],
            "cloud_llm",
            &RepoPathPolicy::empty(),
        );
        assert!(wf.escalates_rationale);
        assert_eq!(wf.lens_ids, vec!["LENS-PROTECTED-PATH"]);
        assert!(wf.blind_spots[0].contains(".github/workflows/deploy.yml"));

        // Built-in Tier-2B secret path is redacted under `cloud_llm`.
        let sec = evaluate_protected_path_risk_lens(
            &[".env.production".to_string()],
            "cloud_llm",
            &RepoPathPolicy::empty(),
        );
        assert!(sec.escalates_rationale);
        assert!(sec.blind_spots[0].contains("<redacted-sensitive-path>"));
        assert!(!sec.blind_spots[0].contains(".env.production"));

        // Custom `policy.lock.json` Tier-1 glob (`billing/**`) escalates via RepoPathPolicy.
        let mut controls =
            PolicyControls::from_template(crate::policy_ratchet::PolicyTemplateKind::Balanced);
        controls.protected_paths_tier1.insert("billing/**".to_string());
        let custom_policy = RepoPathPolicy::from_controls(&controls).expect("valid policy");
        let custom = evaluate_protected_path_risk_lens(
            &["billing/ledger.rs".to_string()],
            "cloud_llm",
            &custom_policy,
        );
        assert!(custom.escalates_rationale);
        assert!(custom.blind_spots[0].contains("billing/ledger.rs"));

        // Integration into `execute_steelman_challenge_for_paths_with_head_at` + idempotent upgrade.
        let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
        let rcu = RcuIndex::new(active_quant_profile_id());
        let cache = QueryLruCache::new(16);
        let mut minimal = Constitution::neutral_uncalibrated_fallback();
        minimal.axioms.clear();
        minimal.expertise_map.guardian_watch.clear();
        let req = SteelmanRequest {
            decision_summary: "Refactor billing ledger posting path",
            reversibility: Reversibility::TwoWayDoor,
            namespace: "ws:policy-test",
            egress_mode: "cloud_llm",
        };
        let files = vec!["billing/ledger.rs".to_string()];
        let mut resp = execute_steelman_challenge_for_paths_with_head_at(
            &pool,
            None,
            &rcu,
            &DeterministicEmbedder::default(),
            None,
            &cache,
            &minimal,
            &req,
            &files,
            Some("2026-12-22T10:00:00Z"),
        )
        .unwrap();
        assert!(!resp.requires_explicit_rationale);
        apply_repo_policy_protected_path_lens(&mut resp, &files, "cloud_llm", &custom_policy);
        assert!(resp.requires_explicit_rationale);
        assert_eq!(resp.risk_lens_blind_spots.len(), 1);
        // Re-applying is strictly idempotent (no duplicate line).
        apply_repo_policy_protected_path_lens(&mut resp, &files, "cloud_llm", &custom_policy);
        assert_eq!(resp.risk_lens_blind_spots.len(), 1);
    }

    #[test]
    fn scip_fanout_lens_filters_kinds_respects_egress_and_scrubs_untrusted_names() {
        let code_pool = SqlitePool::open_code_in_memory(1).unwrap();
        let conn = code_pool.acquire().unwrap();
        let ns = "ws:fanout";
        let target_sym = "scip core 1.0 db/query_all().";
        upsert_scip_symbol_for_namespace(
            &conn,
            ns,
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "src/db.rs".into(),
                symbol: target_sym.into(),
                kind: "Function".into(),
                display_name: "query_all".into(),
                doc_summary: None,
            },
        )
        .unwrap();

        // Seed 6 Field/Variable noise references -> must NOT trigger fanout!
        for idx in 0..6 {
            let f = format!("src/noise_{idx}.rs");
            let s = format!("scip core 1.0 noise_{idx}/field_{idx}.");
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: f.clone(),
                    symbol: s.clone(),
                    kind: if idx % 2 == 0 { "Field" } else { "Variable" }.into(),
                    display_name: format!("field_{idx}"),
                    doc_summary: None,
                },
            )
            .unwrap();
            upsert_scip_relationship_for_namespace(
                &conn,
                ns,
                &ScipRelationship {
                    src_file_path: f,
                    src_symbol: s,
                    dst_file_path: "src/db.rs".into(),
                    dst_symbol: target_sym.into(),
                    rel_kind: "REFERENCES".into(),
                },
            )
            .unwrap();
        }
        assert!(
            evaluate_scip_fanout_risk_lens(
                &conn,
                ns,
                "strictly_local",
                &["src/db.rs".to_string()],
                None
            )
            .unwrap()
            .is_none(),
            "Field/Variable references must not trigger SCIP fanout lens"
        );

        // Seed 3 real external Function callers (2 shareable, 1 local_only).
        for (idx, sens) in [
            (0, Sensitivity::Shareable),
            (1, Sensitivity::Shareable),
            (2, Sensitivity::LocalOnly),
        ] {
            let f = format!("src/caller_{idx}.rs");
            let s = format!("scip core 1.0 caller_{idx}/handle_{idx}().");
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                sens,
                &ScipSymbol {
                    file_path: f.clone(),
                    symbol: s.clone(),
                    kind: "Function".into(),
                    display_name: format!("handle_{idx}"),
                    doc_summary: None,
                },
            )
            .unwrap();
            upsert_scip_relationship_for_namespace(
                &conn,
                ns,
                &ScipRelationship {
                    src_file_path: f,
                    src_symbol: s,
                    dst_file_path: "src/db.rs".into(),
                    dst_symbol: target_sym.into(),
                    rel_kind: "CALLS".into(),
                },
            )
            .unwrap();
        }

        // Under cloud_llm only 2 callers visible (< 3) -> None.
        assert!(
            evaluate_scip_fanout_risk_lens(
                &conn,
                ns,
                "cloud_llm",
                &["src/db.rs".to_string()],
                None
            )
            .unwrap()
            .is_none()
        );
        // Under strictly_local all 3 external caller files visible -> triggers.
        let local_alert = evaluate_scip_fanout_risk_lens(
            &conn,
            ns,
            "strictly_local",
            &["src/db.rs".to_string()],
            None,
        )
        .unwrap()
        .expect("strictly_local 3 external caller files must trigger fanout lens");
        assert!(local_alert.contains("3 incoming Type/Function caller(s) across 3 external file(s)"));

        // Control/bidi/backtick characters inside SCIP display_name must be scrubbed in output.
        let evil_sym = "scip core 1.0 evil/fn().";
        upsert_scip_symbol_for_namespace(
            &conn,
            ns,
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "src/aaa_evil.rs".into(),
                symbol: evil_sym.into(),
                kind: "Function".into(),
                display_name: "spoof\x1b]0;title\u{202E}`inject`".into(),
                doc_summary: None,
            },
        )
        .unwrap();
        upsert_scip_relationship_for_namespace(
            &conn,
            ns,
            &ScipRelationship {
                src_file_path: "src/aaa_evil.rs".into(),
                src_symbol: evil_sym.into(),
                dst_file_path: "src/db.rs".into(),
                dst_symbol: target_sym.into(),
                rel_kind: "CALLS".into(),
            },
        )
        .unwrap();
        let scrubbed = evaluate_scip_fanout_risk_lens(
            &conn,
            ns,
            "cloud_llm",
            &["src/db.rs".to_string()],
            None,
        )
        .unwrap()
        .expect("3 shareable external caller files trigger fanout");
        assert!(!scrubbed.contains('\x1b'), "raw ESC must be scrubbed: {scrubbed:?}");
        assert!(!scrubbed.contains('\u{202E}'), "raw bidi must be scrubbed: {scrubbed:?}");
        assert!(scrubbed.contains("spoof?]0;title?'inject'"), "{scrubbed}");

        // Absolute paths must be rejected rather than stripped to relative paths.
        assert!(
            evaluate_scip_fanout_risk_lens(
                &conn,
                ns,
                "strictly_local",
                &["/src/db.rs".to_string()],
                None,
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn merged_protected_path_lens_preserves_changed_files_and_catches_wildcard_draft_globs() {
        let mut controls =
            PolicyControls::from_template(crate::policy_ratchet::PolicyTemplateKind::Balanced);
        controls.protected_paths_tier1.insert("billing/ledger.rs".to_string());
        let custom_policy = RepoPathPolicy::from_controls(&controls).expect("valid policy");

        let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
        let rcu = RcuIndex::new(active_quant_profile_id());
        let cache = QueryLruCache::new(16);
        let mut minimal = Constitution::neutral_uncalibrated_fallback();
        minimal.axioms.clear();
        minimal.expertise_map.guardian_watch.clear();
        let req = SteelmanRequest {
            decision_summary: "Update billing settlement workflow",
            reversibility: Reversibility::TwoWayDoor,
            namespace: "ws:glob-lens-test",
            egress_mode: "cloud_llm",
        };
        let changed = vec![".github/workflows/release.yml".to_string()];
        let draft_globs = vec!["billing/**".to_string()];
        let mut resp = execute_steelman_challenge_for_paths_with_head_at(
            &pool,
            None,
            &rcu,
            &DeterministicEmbedder::default(),
            None,
            &cache,
            &minimal,
            &req,
            &changed,
            Some("2026-12-23T10:00:00Z"),
        )
        .unwrap();
        apply_repo_policy_protected_path_lens_with_globs(
            &mut resp,
            &changed,
            &draft_globs,
            "cloud_llm",
            &custom_policy,
        );
        assert!(resp.requires_explicit_rationale);
        assert_eq!(resp.risk_lens_blind_spots.len(), 1);
        let line = &resp.risk_lens_blind_spots[0];
        assert!(line.contains(".github/workflows/release.yml"), "{line}");
        assert!(line.contains("billing/**"), "{line}");
    }
}
