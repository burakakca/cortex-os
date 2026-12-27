//! Slim read-only review helpers for pre-seal ADR and `cortex decide` review cards.
//!
//! Strictly zero-sidecar (`allow_shm_create = false`), zero-model, and `effective_egress`-aware
//! (defaulting non-local egress to `sensitivity IN ('public', 'shareable')` + sensitive-path
//! filtering so callers can safely opt into `"strictly_local"` exclusively for local `/dev/tty`
//! rendering).

#![forbid(unsafe_code)]

use super::conflicts::{
    clauses_share_subject, extract_unit_bearing_clause_from_text, extract_unit_bearing_clauses,
    format_unit_set, sets_conflict_for_dimension,
};
use super::scip_drift::{commit_shas_match, query_scip_meta, resolve_git_head_sha};
use super::sqlite_ro::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
use super::workspace_files::{
    collect_workspace_context, path_exists_under_ws_nofollow, path_is_secret_or_git,
};
use super::{
    GlobExpansion, ScipHealthStatus, adr_globs_match_path, expand_normalized_glob,
};
use crate::critic::glob_matches_path;
use crate::exocortex::{Constitution, ConstitutionAxiom};
use crate::exocortex_matching::rank_axioms_with_overlap;
use crate::md_sync::parse_markdown_adr;
use crate::path_globs::extract_path_globs_from_text;
use crate::retrieval::normalize_retrieval_egress;
use crate::schema::{EpistemicStatus, Sensitivity};
use crate::scip_prune::is_sensitive_scip_document_path;
use rusqlite::params;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

const MAX_SCIP_BLAST_MATCHED_FILES: usize = 32;
const MAX_SCIP_BLAST_ROWS_PER_DIR: i64 = 128;
const MAX_SCIP_BLAST_SAMPLES: usize = 3;
const MAX_OVERLAPPING_ADRS_PREVIEW: usize = 6;
const MAX_OVERLAPPING_AXIOMS_PREVIEW: usize = 4;

/// Strictly Type/Module/Function/Method kinds (excluding `Field`, `Variable`, `Constant`,
/// `Property`, `EnumMember`, `Reference`, and `UnspecifiedKind`) so SCIP blast-radius counts
/// reflect real structural callers rather than local-variable or struct-field noise.
const SQL_SCIP_ONE_HOP_INCOMING_CALLERS: &str = "SELECT r.src_file_path, r.src_symbol,
        COALESCE(src.display_name, r.src_symbol) AS src_display, r.rel_kind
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
     LIMIT ?4";

const SQL_SCIP_ONE_HOP_OUTGOING_DEPS: &str = "SELECT r.dst_file_path, r.dst_symbol,
        COALESCE(dst.display_name, r.dst_symbol) AS dst_display, r.rel_kind
     FROM scip_relationships r
     JOIN scip_symbols src
       ON src.namespace = r.namespace
      AND src.file_path = r.src_file_path
      AND src.symbol = r.src_symbol
     LEFT JOIN scip_symbols dst
       ON dst.namespace = r.namespace
      AND dst.file_path = r.dst_file_path
      AND dst.symbol = r.dst_symbol
     WHERE r.namespace = ?1
       AND r.src_file_path = ?2
       AND src.kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','Module','Namespace','Package','Object','StaticMethod',
         'TraitMethod','AbstractMethod','ExtensionMethod','SingletonMethod'
       )
       AND (r.dst_file_path = '<external>' OR dst.kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','Module','Namespace','Package','Object','StaticMethod',
         'TraitMethod','AbstractMethod','ExtensionMethod','SingletonMethod'
       ))
       AND (?3 = 'strictly_local' OR (
           src.sensitivity IN ('public', 'shareable')
           AND ((r.dst_file_path = '<external>' AND dst.sensitivity IS NULL)
                OR dst.sensitivity IN ('public', 'shareable'))
       ))
     ORDER BY r.dst_file_path ASC, r.dst_symbol ASC
     LIMIT ?4";

const SQL_ACTIVE_DB_NODES_FOR_PREVIEW: &str = "SELECT uid, title, body, epistemic_status
     FROM nodes
     WHERE namespace = ?1
       AND stage_status = 'ACTIVE'
       AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
       AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
     ORDER BY uid ASC
     LIMIT 256";

const SQL_RETIRED_DB_UIDS_FOR_PREVIEW: &str = "SELECT uid
     FROM nodes
     WHERE namespace = ?1
       AND stage_status IN ('DEPRECATED', 'ARCHIVED')";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobMatchSummary {
    pub glob: String,
    pub matched_files: usize,
    pub unverifiable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlappingAdrItem {
    pub uid: String,
    pub title: String,
    pub source: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitConflictPreviewItem {
    pub related_uid: String,
    pub dimension: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlappingAxiomItem {
    pub id: String,
    pub statement: String,
    pub matched_terms: Vec<String>,
}

pub use super::links::ActiveConflictPreviewItem;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReviewConflictPreview {
    pub glob_matches: Vec<GlobMatchSummary>,
    pub overlapping_adrs: Vec<OverlappingAdrItem>,
    pub unit_conflicts: Vec<UnitConflictPreviewItem>,
    pub active_conflicts: Vec<ActiveConflictPreviewItem>,
    pub overlapping_axioms: Vec<OverlappingAxiomItem>,
    pub scip_blast_radius: ScipBlastRadiusSummary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipBlastCallerSample {
    pub file_path: String,
    pub display_name: String,
    pub rel_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipBlastRadiusSummary {
    pub status: ScipHealthStatus,
    pub detail: Option<String>,
    pub scoped_files_checked: usize,
    pub incoming_caller_symbols: usize,
    pub incoming_caller_files: usize,
    pub outgoing_dep_symbols: usize,
    pub outgoing_dep_files: usize,
    pub top_incoming_samples: Vec<ScipBlastCallerSample>,
}

impl Default for ScipBlastRadiusSummary {
    fn default() -> Self {
        Self {
            status: ScipHealthStatus::Absent,
            detail: None,
            scoped_files_checked: 0,
            incoming_caller_symbols: 0,
            incoming_caller_files: 0,
            outgoing_dep_symbols: 0,
            outgoing_dep_files: 0,
            top_incoming_samples: Vec::new(),
        }
    }
}

fn is_literal_non_wildcard_glob(pat: &str) -> bool {
    !pat.contains('*') && !pat.contains('?') && !pat.contains('[') && !pat.contains('{')
}

fn normalized_glob_set(globs: &[String]) -> HashSet<String> {
    let mut set = HashSet::new();
    for g in globs {
        if let GlobExpansion::Patterns(pats) = expand_normalized_glob(g) {
            for p in pats {
                set.insert(p.to_ascii_lowercase());
            }
        }
    }
    set
}

fn globs_overlap(
    cand_globs: &[String],
    cand_matched: &HashSet<usize>,
    cand_lits: &HashSet<String>,
    other_globs: &[String],
    other_excludes: &[String],
    tracked_files: &[String],
) -> bool {
    if cand_globs.is_empty() || other_globs.is_empty() {
        return false;
    }
    if !cand_matched.is_empty()
        && tracked_files.iter().enumerate().any(|(idx, fp)| {
            cand_matched.contains(&idx)
                && super::adr_effective_globs_match_path(other_globs, other_excludes, fp)
        })
    {
        return true;
    }
    normalized_glob_set(other_globs)
        .iter()
        .any(|g| cand_lits.contains(g))
}

/// Evaluate live workspace file counts, active ADR/axiom overlaps, deterministic unit-parameter
/// conflicts, and `HEAD`-fresh SCIP 1-hop blast radius for a candidate ADR or `cortex decide`
/// payload strictly read-only (`allow_shm_create = false`, zero ML models).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_candidate_review_preview(
    workspace: &Path,
    db_path_opt: Option<&Path>,
    code_db_path_opt: Option<&Path>,
    namespace: &str,
    effective_egress: &str,
    candidate_uid: &str,
    candidate_title: &str,
    candidate_body: &str,
    candidate_globs: &[String],
    expected_euid: u32,
) -> ReviewConflictPreview {
    evaluate_candidate_review_preview_with_excludes(
        workspace,
        db_path_opt,
        code_db_path_opt,
        namespace,
        effective_egress,
        candidate_uid,
        candidate_title,
        candidate_body,
        candidate_globs,
        &[],
        &[],
        expected_euid,
    )
}

/// Variant of [`evaluate_candidate_review_preview`] that respects recall-only `exclude_path_globs`
/// and suppresses spurious `unit_conflicts` across declared/active `amends:` pairs.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_candidate_review_preview_with_excludes(
    workspace: &Path,
    db_path_opt: Option<&Path>,
    code_db_path_opt: Option<&Path>,
    namespace: &str,
    effective_egress: &str,
    candidate_uid: &str,
    candidate_title: &str,
    candidate_body: &str,
    candidate_globs: &[String],
    candidate_exclude_globs: &[String],
    candidate_amends: &[String],
    expected_euid: u32,
) -> ReviewConflictPreview {
    let egress = normalize_retrieval_egress(effective_egress);
    let strictly_local = egress == "strictly_local";
    let mut preview = ReviewConflictPreview::default();

    let Ok(ws_ctx) = collect_workspace_context(workspace, expected_euid, strictly_local, None, false) else {
        preview.scip_blast_radius = ScipBlastRadiusSummary {
            status: ScipHealthStatus::Unreadable,
            detail: Some("workspace scan unavailable".to_string()),
            ..Default::default()
        };
        return preview;
    };

    // 1. Live matched-file count per declared `path_glob`.
    let mut cand_matched_indices: HashSet<usize> = HashSet::new();
    let mut matched_rel_files: Vec<String> = Vec::new();
    let mut seen_matched_files: HashSet<usize> = HashSet::new();
    for raw_glob in candidate_globs {
        match expand_normalized_glob(raw_glob) {
            GlobExpansion::Unverifiable => {
                preview.glob_matches.push(GlobMatchSummary {
                    glob: raw_glob.clone(),
                    matched_files: 0,
                    unverifiable: true,
                });
            }
            GlobExpansion::Patterns(pats) => {
                let mut count = 0usize;
                for (idx, fp) in ws_ctx.tracked_files.iter().enumerate() {
                    if pats.iter().any(|p| glob_matches_path(p, fp))
                        && (candidate_exclude_globs.is_empty()
                            || !adr_globs_match_path(candidate_exclude_globs, fp))
                    {
                        count += 1;
                        cand_matched_indices.insert(idx);
                        if seen_matched_files.insert(idx) {
                            matched_rel_files.push(fp.clone());
                        }
                    }
                }
                if count == 0
                    && pats.iter().any(|p| {
                        is_literal_non_wildcard_glob(p)
                            && !path_is_secret_or_git(p)
                            && (candidate_exclude_globs.is_empty()
                                || !adr_globs_match_path(candidate_exclude_globs, p))
                            && path_exists_under_ws_nofollow(&ws_ctx.canon_ws_root, p, expected_euid)
                    })
                {
                    count = 1;
                }
                preview.glob_matches.push(GlobMatchSummary {
                    glob: raw_glob.clone(),
                    matched_files: count,
                    unverifiable: false,
                });
            }
        }
    }

    let cand_lits = normalized_glob_set(candidate_globs);
    let mut cand_clauses = extract_unit_bearing_clauses(candidate_body);
    if cand_clauses.is_empty()
        && let Some(fallback_clause) = extract_unit_bearing_clause_from_text(candidate_body)
    {
        cand_clauses.push(fallback_clause);
    }

    // 2. Collect retired/superseded UIDs across on-disk `docs/adr/` and RO `cortex.sqlite`
    //    so superseded or deprecated decisions never surface as overlapping active peers.
    let mut retired_uids: HashSet<String> = HashSet::new();
    let parsed_on_disk: Vec<crate::ParsedAdrDocument> = ws_ctx
        .adr_files
        .iter()
        .filter_map(|file| file.content.as_deref().ok())
        .filter_map(|raw| parse_markdown_adr(raw).ok())
        .collect();
    for parsed in &parsed_on_disk {
        if parsed.frontmatter.epistemic_status == Some(EpistemicStatus::HumanVerified) {
            for sup in &parsed.frontmatter.supersedes {
                let s = sup.trim();
                if !s.is_empty() {
                    retired_uids.insert(s.to_ascii_uppercase());
                }
            }
        }
    }

    let opened_db_conn = db_path_opt.and_then(|db_path| {
        match open_sqlite_readonly_wal_safe(db_path, expected_euid, false) {
            OpenRoOutcome::Opened(conn) => Some(conn),
            _ => None,
        }
    });
    if let Some(ref conn) = opened_db_conn
        && let Ok(mut stmt) = conn.prepare(SQL_RETIRED_DB_UIDS_FOR_PREVIEW)
        && let Ok(rows) = stmt.query_map(params![namespace], |r| r.get::<_, String>(0))
    {
        for uid in rows.flatten() {
            retired_uids.insert(uid.trim().to_ascii_uppercase());
        }
    }

    let cand_amends_upper: HashSet<String> = candidate_amends
        .iter()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    let db_amend_peers_upper =
        super::links::load_db_amendment_peers_upper(opened_db_conn.as_ref(), namespace, candidate_uid);

    // 3. Collect active ADRs from on-disk `docs/adr/` + read-only `cortex.sqlite` (zero sidecars).
    type ActiveReviewPeer = (String, String, Vec<String>, Vec<String>, &'static str);
    let mut active_peers: BTreeMap<String, ActiveReviewPeer> = BTreeMap::new();
    for parsed in &parsed_on_disk {
        let fm = &parsed.frontmatter;
        if fm.epistemic_status != Some(EpistemicStatus::HumanVerified) {
            continue;
        }
        let sens = fm.sensitivity.unwrap_or(Sensitivity::LocalOnly);
        if !strictly_local && sens == Sensitivity::LocalOnly {
            continue;
        }
        let Some(uid) = fm
            .uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let up = uid.to_ascii_uppercase();
        if uid.eq_ignore_ascii_case(candidate_uid) || retired_uids.contains(&up) {
            continue;
        }
        let globs = if !fm.path_globs.is_empty() {
            fm.path_globs.clone()
        } else {
            parsed
                .raw_frontmatter_yaml
                .as_deref()
                .map(extract_path_globs_from_text)
                .unwrap_or_default()
        };
        let title = fm
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(uid)
            .to_string();
        active_peers.insert(up.clone(), (uid.to_string(), title, globs, fm.exclude_path_globs.clone(), "docs/adr"));
        let is_amends_pair = cand_amends_upper.contains(&up)
            || db_amend_peers_upper.contains(&up)
            || fm.amends.iter().any(|a| a.trim().eq_ignore_ascii_case(candidate_uid));
        // Check unit conflicts directly against parsed decision clauses (skipping amending pairs).
        if !is_amends_pair
            && !cand_clauses.is_empty()
            && globs_overlap(candidate_globs, &cand_matched_indices, &cand_lits, &active_peers[&up].2, &active_peers[&up].3, &ws_ctx.tracked_files)
        {
            collect_clause_unit_conflicts(
                &cand_clauses,
                &extract_unit_bearing_clauses(&parsed.body),
                uid,
                &mut preview.unit_conflicts,
            );
        }
    }

    if let Some(ref conn) = opened_db_conn
        && let Ok(mut stmt) = conn.prepare(SQL_ACTIVE_DB_NODES_FOR_PREVIEW)
        && let Ok(rows) = stmt.query_map(params![namespace, egress], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
    {
        for row in rows.flatten() {
            let (uid, title, body, epistemic) = row;
            if uid.eq_ignore_ascii_case(candidate_uid) || epistemic == "CONSTITUTIONAL" {
                continue;
            }
            let up = uid.to_ascii_uppercase();
            let globs = extract_path_globs_from_text(&body);
            let is_new_peer = !active_peers.contains_key(&up);
            if is_new_peer {
                let peer_excludes =
                    super::links::load_sqlite_peer_exclude_globs(conn, namespace, &uid);
                let is_amends_pair =
                    cand_amends_upper.contains(&up) || db_amend_peers_upper.contains(&up);
                if !is_amends_pair
                    && !cand_clauses.is_empty()
                    && globs_overlap(candidate_globs, &cand_matched_indices, &cand_lits, &globs, &peer_excludes, &ws_ctx.tracked_files)
                {
                    let mut peer_clauses = extract_unit_bearing_clauses(&body);
                    if peer_clauses.is_empty()
                        && let Some(c) = extract_unit_bearing_clause_from_text(&body)
                    {
                        peer_clauses.push(c);
                    }
                    collect_clause_unit_conflicts(
                        &cand_clauses,
                        &peer_clauses,
                        &uid,
                        &mut preview.unit_conflicts,
                    );
                }
                active_peers.insert(up, (uid, title, globs, peer_excludes, "sqlite"));
            }
        }
    }

    for (uid, title, globs, excludes, source) in active_peers.values() {
        if preview.overlapping_adrs.len() >= MAX_OVERLAPPING_ADRS_PREVIEW {
            break;
        }
        if globs_overlap(candidate_globs, &cand_matched_indices, &cand_lits, globs, excludes, &ws_ctx.tracked_files) {
            preview.overlapping_adrs.push(OverlappingAdrItem {
                uid: uid.clone(),
                title: title.clone(),
                source,
            });
        }
    }

    let mut touch_uids_upper: HashSet<String> = cand_amends_upper
        .union(&db_amend_peers_upper)
        .cloned()
        .collect();
    touch_uids_upper.insert(candidate_uid.trim().to_ascii_uppercase());
    for peer in &preview.overlapping_adrs {
        touch_uids_upper.insert(peer.uid.trim().to_ascii_uppercase());
    }
    preview.active_conflicts = super::links::load_active_conflicts_for_preview(
        opened_db_conn.as_ref(),
        namespace,
        egress,
        &touch_uids_upper,
    );

    // 3. Overlapping `CONSTITUTIONAL` axioms (deterministic zero-model lexical/code-token match
    //    plus unit-parameter conflict check against `_genesis/constitution.yaml`).
    if !ws_ctx.constitution_axioms.is_empty() {
        let query_text = format!("{candidate_title}\n{candidate_body}");
        let mut synthetic_const = Constitution::neutral_uncalibrated_fallback();
        synthetic_const.axioms = ws_ctx.constitution_axioms.clone();
        for (hits, terms, ax) in rank_axioms_with_overlap(&synthetic_const, &query_text, None) {
            if hits > 0 && preview.overlapping_axioms.len() < MAX_OVERLAPPING_AXIOMS_PREVIEW {
                preview.overlapping_axioms.push(OverlappingAxiomItem {
                    id: ax.id,
                    statement: ax.statement,
                    matched_terms: terms,
                });
            }
        }
        if !cand_clauses.is_empty() {
            collect_axiom_unit_conflicts(
                &cand_clauses,
                &ws_ctx.constitution_axioms,
                &mut preview.unit_conflicts,
            );
        }
    }

    // 4. Fresh-gated (`scip_meta.commit_sha == HEAD`) 1-hop SCIP blast radius for `path_globs`.
    preview.scip_blast_radius = evaluate_scip_blast_radius(
        &ws_ctx.canon_ws_root,
        ws_ctx.has_git,
        code_db_path_opt,
        namespace,
        egress,
        &matched_rel_files,
        expected_euid,
    );

    preview
}

fn collect_clause_unit_conflicts(
    cand_clauses: &[super::conflicts::UnitBearingClause],
    peer_clauses: &[super::conflicts::UnitBearingClause],
    peer_uid: &str,
    out: &mut Vec<UnitConflictPreviewItem>,
) {
    let mut emitted_ms = false;
    let mut emitted_b = false;
    for ca in cand_clauses {
        for cb in peer_clauses {
            if !clauses_share_subject(ca, cb) {
                continue;
            }
            if !emitted_ms && sets_conflict_for_dimension("ms", &ca.ms_values, &cb.ms_values) {
                emitted_ms = true;
                out.push(UnitConflictPreviewItem {
                    related_uid: peer_uid.to_string(),
                    dimension: "ms",
                    detail: format!(
                        "{} vs {}",
                        format_unit_set(&ca.ms_values, "ms"),
                        format_unit_set(&cb.ms_values, "ms")
                    ),
                });
            }
            if !emitted_b && sets_conflict_for_dimension("B", &ca.byte_values, &cb.byte_values) {
                emitted_b = true;
                out.push(UnitConflictPreviewItem {
                    related_uid: peer_uid.to_string(),
                    dimension: "B",
                    detail: format!(
                        "{} vs {}",
                        format_unit_set(&ca.byte_values, "B"),
                        format_unit_set(&cb.byte_values, "B")
                    ),
                });
            }
            if emitted_ms && emitted_b {
                return;
            }
        }
    }
}

fn collect_axiom_unit_conflicts(
    cand_clauses: &[super::conflicts::UnitBearingClause],
    axioms: &[ConstitutionAxiom],
    out: &mut Vec<UnitConflictPreviewItem>,
) {
    for ax in axioms {
        if let Some(ax_clause) = extract_unit_bearing_clause_from_text(&ax.statement) {
            collect_clause_unit_conflicts(cand_clauses, &[ax_clause], &ax.id, out);
        }
    }
}

fn evaluate_scip_blast_radius(
    canon_ws_root: &Path,
    has_git: bool,
    code_db_path_opt: Option<&Path>,
    namespace: &str,
    egress: &str,
    matched_rel_files: &[String],
    expected_euid: u32,
) -> ScipBlastRadiusSummary {
    if matched_rel_files.is_empty() {
        return ScipBlastRadiusSummary {
            status: ScipHealthStatus::Absent,
            detail: Some("no matched workspace files for path_globs".to_string()),
            ..Default::default()
        };
    }
    if !has_git {
        return ScipBlastRadiusSummary {
            status: ScipHealthStatus::HeadUnavailable,
            detail: Some("not a Git repository".to_string()),
            ..Default::default()
        };
    }
    let Some(head_sha) = resolve_git_head_sha(canon_ws_root) else {
        return ScipBlastRadiusSummary {
            status: ScipHealthStatus::HeadUnavailable,
            detail: Some("Git HEAD unavailable".to_string()),
            ..Default::default()
        };
    };
    let Some(code_db_path) = code_db_path_opt else {
        return ScipBlastRadiusSummary {
            status: ScipHealthStatus::Absent,
            detail: Some("cortex_code.sqlite path unavailable".to_string()),
            ..Default::default()
        };
    };

    let conn = match open_sqlite_readonly_wal_safe(code_db_path, expected_euid, false) {
        OpenRoOutcome::Opened(c) => c,
        OpenRoOutcome::Absent => {
            return ScipBlastRadiusSummary {
                status: ScipHealthStatus::Absent,
                detail: Some("cortex_code.sqlite absent".to_string()),
                ..Default::default()
            };
        }
        OpenRoOutcome::SandboxRestricted(msg) => {
            return ScipBlastRadiusSummary {
                status: ScipHealthStatus::SandboxRestricted,
                detail: Some(msg),
                ..Default::default()
            };
        }
        OpenRoOutcome::Unreadable(msg) | OpenRoOutcome::Tamper(msg) => {
            return ScipBlastRadiusSummary {
                status: ScipHealthStatus::Unreadable,
                detail: Some(msg),
                ..Default::default()
            };
        }
    };

    match query_scip_meta(&conn, namespace) {
        Ok(Some((indexed_sha, _))) if commit_shas_match(&indexed_sha, &head_sha) => {}
        Ok(Some((indexed_sha, _))) => {
            return ScipBlastRadiusSummary {
                status: ScipHealthStatus::StaleSkipped,
                detail: Some(format!(
                    "SCIP commit_sha ({}) != HEAD ({})",
                    &indexed_sha[..indexed_sha.len().min(10)],
                    &head_sha[..head_sha.len().min(10)]
                )),
                ..Default::default()
            };
        }
        Ok(None) => {
            return ScipBlastRadiusSummary {
                status: ScipHealthStatus::NotIndexed,
                detail: Some("namespace not indexed in cortex_code.sqlite".to_string()),
                ..Default::default()
            };
        }
        Err(msg) => {
            return ScipBlastRadiusSummary {
                status: ScipHealthStatus::Unreadable,
                detail: Some(msg),
                ..Default::default()
            };
        }
    }

    let allow_sensitive = egress == "strictly_local";
    let scoped: Vec<&str> = matched_rel_files
        .iter()
        .map(String::as_str)
        .take(MAX_SCIP_BLAST_MATCHED_FILES)
        .collect();
    let scoped_set: HashSet<&str> = matched_rel_files.iter().map(String::as_str).collect();

    let mut incoming_syms: BTreeSet<(String, String)> = BTreeSet::new();
    let mut incoming_files: BTreeSet<String> = BTreeSet::new();
    let mut outgoing_syms: BTreeSet<(String, String)> = BTreeSet::new();
    let mut outgoing_files: BTreeSet<String> = BTreeSet::new();
    let mut top_samples: Vec<ScipBlastCallerSample> = Vec::new();
    let mut seen_samples: HashSet<(String, String)> = HashSet::new();

    if let Ok(mut in_stmt) = conn.prepare(SQL_SCIP_ONE_HOP_INCOMING_CALLERS) {
        for &fp in &scoped {
            if let Ok(rows) = in_stmt.query_map(
                params![namespace, fp, egress, MAX_SCIP_BLAST_ROWS_PER_DIR],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            ) {
                for (src_file, src_sym, src_dn, rel_kind) in rows.flatten() {
                    if scoped_set.contains(src_file.as_str())
                        || src_file == "<external>"
                        || (!allow_sensitive && is_sensitive_scip_document_path(&src_file))
                    {
                        continue;
                    }
                    incoming_files.insert(src_file.clone());
                    incoming_syms.insert((src_file.clone(), src_sym));
                    if top_samples.len() < MAX_SCIP_BLAST_SAMPLES
                        && seen_samples.insert((src_file.clone(), src_dn.clone()))
                    {
                        top_samples.push(ScipBlastCallerSample {
                            file_path: src_file,
                            display_name: src_dn,
                            rel_kind,
                        });
                    }
                }
            }
        }
    }

    if let Ok(mut out_stmt) = conn.prepare(SQL_SCIP_ONE_HOP_OUTGOING_DEPS) {
        for &fp in &scoped {
            if let Ok(rows) = out_stmt.query_map(
                params![namespace, fp, egress, MAX_SCIP_BLAST_ROWS_PER_DIR],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            ) {
                for (dst_file, dst_sym) in rows.flatten() {
                    if scoped_set.contains(dst_file.as_str())
                        || dst_file == "<external>"
                        || (!allow_sensitive && is_sensitive_scip_document_path(&dst_file))
                    {
                        continue;
                    }
                    outgoing_files.insert(dst_file.clone());
                    outgoing_syms.insert((dst_file, dst_sym));
                }
            }
        }
    }

    ScipBlastRadiusSummary {
        status: ScipHealthStatus::Fresh,
        detail: None,
        scoped_files_checked: scoped.len(),
        incoming_caller_symbols: incoming_syms.len(),
        incoming_caller_files: incoming_files.len(),
        outgoing_dep_symbols: outgoing_syms.len(),
        outgoing_dep_files: outgoing_files.len(),
        top_incoming_samples: top_samples,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::code_search_store::upsert_scip_meta_for_namespace;
    use crate::db::{upsert_scip_relationship_for_namespace, upsert_scip_symbol_for_namespace};
    use crate::{ScipRelationship, ScipSymbol, SqlitePool};
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "cx-revsup-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn git(repo: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@local")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@local")
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn superseded_adrs_excluded_and_large_glob_scip_self_edges_not_counted_external() {
        let tmp = TempDir::new("sup-and-35");
        let ws = tmp.0.join("ws");
        let code_db = tmp.0.join("cortex_code.sqlite");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("crates/mod")).unwrap();
        git(&ws, &["init", "-q", "-b", "main"]);
        git(&ws, &["config", "commit.gpgsign", "false"]);

        // Create 35 files under `crates/mod/` (> MAX_SCIP_BLAST_MATCHED_FILES = 32).
        for idx in 0..35 {
            fs::write(
                ws.join(format!("crates/mod/f_{idx:02}.rs")),
                format!("pub fn fn_{idx:02}() {{}}\n"),
            )
            .unwrap();
        }
        // Seed a superseded on-disk ADR (`ADR-OLD-1` with 500ms timeout) and its successor `ADR-NEW-2`.
        fs::write(
            ws.join("docs/adr/ADR-OLD-1.md"),
            "---\nuid: ADR-OLD-1\ntitle: Retired Timeout\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\npath_globs:\n  - \"crates/mod/**\"\n---\n\n## Decision\nTimeout must be 500ms.\n",
        )
        .unwrap();
        fs::write(
            ws.join("docs/adr/ADR-NEW-2.md"),
            "---\nuid: ADR-NEW-2\ntitle: Current Policy\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nsupersedes:\n  - ADR-OLD-1\npath_globs:\n  - \"crates/mod/**\"\n---\n\n## Decision\nUse adaptive timeouts.\n",
        )
        .unwrap();
        git(&ws, &["add", "."]);
        git(&ws, &["commit", "-q", "-m", "seed"]);
        let head = git(&ws, &["rev-parse", "HEAD"]);

        let ns = "ws:revsup-test";
        {
            let pool = SqlitePool::open_code(&code_db, 1).unwrap();
            let conn = pool.acquire().unwrap();
            upsert_scip_meta_for_namespace(&conn, ns, "0.4.0", &head, "2026-12-22T10:00:00Z")
                .unwrap();
            // Edge from file #34 (`crates/mod/f_34.rs`) into file #0 (`crates/mod/f_00.rs`) — both inside glob!
            let dst = "scip demo 1.0 mod/fn_00().";
            let src = "scip demo 1.0 mod/fn_34().";
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "crates/mod/f_00.rs".into(),
                    symbol: dst.into(),
                    kind: "Function".into(),
                    display_name: "fn_00".into(),
                    doc_summary: None,
                },
            )
            .unwrap();
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "crates/mod/f_34.rs".into(),
                    symbol: src.into(),
                    kind: "Function".into(),
                    display_name: "fn_34".into(),
                    doc_summary: None,
                },
            )
            .unwrap();
            upsert_scip_relationship_for_namespace(
                &conn,
                ns,
                &ScipRelationship {
                    src_file_path: "crates/mod/f_34.rs".into(),
                    src_symbol: src.into(),
                    dst_file_path: "crates/mod/f_00.rs".into(),
                    dst_symbol: dst.into(),
                    rel_kind: "CALLS".into(),
                },
            )
            .unwrap();
        }

        let euid = fs::metadata(&ws).map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.uid()
        }).unwrap();
        let preview = evaluate_candidate_review_preview(
            &ws,
            None,
            Some(&code_db),
            ns,
            "strictly_local",
            "ADR-CAND-3",
            "Candidate Timeout",
            "## Decision\nTimeout must be 2000ms.\n",
            &["crates/mod/**".to_string()],
            euid,
        );
        // Superseded `ADR-OLD-1` must NOT appear in active overlaps or unit conflicts!
        assert!(
            preview.overlapping_adrs.iter().all(|a| a.uid != "ADR-OLD-1"),
            "superseded ADR-OLD-1 leaked into active overlaps: {:?}",
            preview.overlapping_adrs
        );
        assert!(
            preview.overlapping_adrs.iter().any(|a| a.uid == "ADR-NEW-2"),
            "active ADR-NEW-2 should appear: {:?}",
            preview.overlapping_adrs
        );
        assert!(
            preview.unit_conflicts.is_empty(),
            "superseded ADR-OLD-1 must not produce unit conflicts: {:?}",
            preview.unit_conflicts
        );
        // File #34 -> File #0 is internal to `crates/mod/**`, so incoming_caller_files must be 0!
        assert_eq!(preview.scip_blast_radius.status, ScipHealthStatus::Fresh);
        assert_eq!(preview.scip_blast_radius.incoming_caller_files, 0);
        assert_eq!(preview.scip_blast_radius.incoming_caller_symbols, 0);
    }
}
