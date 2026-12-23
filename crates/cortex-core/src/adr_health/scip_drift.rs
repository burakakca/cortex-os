//! Freshness-gated (`scip_meta.commit_sha == HEAD`) SCIP symbol drift detection
//! (`ADR_DRIFTED_SYMBOLS`) using bounded 3-column B-tree seeks and fail-closed `local_only`
//! isolation.

#![forbid(unsafe_code)]

use super::citations::extract_decision_lines;
pub(super) use super::scip_probes::{SymbolProbe, extract_symbol_probes_from_line_with_dirs};
use super::workspace_files::{
    GitCaptureOutcome, OpenRoOutcome, WorkspaceContext, open_sqlite_readonly_wal_safe,
    run_git_bounded_capture,
};
use super::{
    AdrHealthConfig, AdrHealthError, AdrHealthFinding, AdrHealthSeverity,
    CODE_ADR_DRIFTED_SYMBOLS, ParsedLocalAdr, ScipHealthStatus,
};
use crate::retrieval::normalize_retrieval_egress;
use crate::scip_prune::strip_scip_symbol_prefix;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

const GIT_HEAD_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_GIT_HEAD_BYTES: usize = 256;
const MAX_CANDIDATES_PER_ADR: usize = 32;
const MAX_TOTAL_CANDIDATES: usize = 512;
const MAX_DRIFTED_REPORTED: usize = 10;

const SQL_SCIP_META_BY_NS: &str =
    "SELECT commit_sha, indexed_at FROM scip_meta WHERE namespace = ?1";
const SQL_SCIP_META_LEGACY: &str = "SELECT commit_sha, indexed_at FROM scip_meta LIMIT 1";
pub(super) const SQL_HAS_CLOUD_VISIBLE_SCIP: &str = "SELECT EXISTS(
     SELECT 1 FROM scip_symbols
     WHERE namespace = ?1 AND sensitivity IN ('public', 'shareable')
 )";
pub(super) const SQL_HAS_LOCAL_ONLY_SCIP: &str = "SELECT EXISTS(
     SELECT 1 FROM scip_symbols
     WHERE namespace = ?1 AND sensitivity = 'local_only'
 )";

/// Exact 3-column index seek over `idx_scip_sym_ns_kind_lower_dn(namespace, kind, lower(display_name))`.
pub(super) const SQL_FIND_SCIP_DEF_BY_LOWER_DN: &str = "SELECT symbol, kind, display_name, file_path
     FROM scip_symbols
     WHERE namespace = ?1
       AND kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','EnumMember','Property','Constant','Field','Module',
         'Namespace','Package','Object','StaticMethod','TraitMethod',
         'AbstractMethod','ExtensionMethod','SingletonMethod','Variable',
         'Symbol','UnspecifiedKind'
       )
       AND lower(display_name) = ?2
       AND (?3 = 'strictly_local' OR sensitivity IN ('public', 'shareable'))
     LIMIT 64";

/// File-scoped fallback over `scip_symbols` PK `(namespace, file_path, symbol)` for ubiquitous
/// display names exceeding `SCIP_DN_CACHE_LIMIT`, pushing optional `owner_lower` (`?5`) into SQL.
pub(super) const SQL_FIND_SCIP_DEF_IN_FILE_BY_LOWER_DN: &str = "SELECT symbol, display_name
     FROM scip_symbols
     WHERE namespace = ?1
       AND file_path = ?2
       AND kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','EnumMember','Property','Constant','Field','Module',
         'Namespace','Package','Object','StaticMethod','TraitMethod',
         'AbstractMethod','ExtensionMethod','SingletonMethod','Variable',
         'Symbol','UnspecifiedKind'
       )
       AND lower(display_name) = ?3
       AND (?4 = 'strictly_local' OR sensitivity IN ('public', 'shareable'))
       AND (?5 = '' OR instr(lower(symbol), ?5) > 0)
     LIMIT 16";

/// Single-query outgoing `scip_relationships` check from `src_file_path` to any visible
/// definition-kind `dst` matching `lower(dst.display_name) = ?3` and optional `owner_lower` (`?5`),
/// enforcing `H12` sensitivity on both `src` and `dst`.
pub(super) const SQL_FIND_SCIP_OUTGOING_REL_BY_LOWER_DN: &str = "SELECT dst.symbol, dst.display_name
     FROM scip_relationships r
     INNER JOIN scip_symbols src
       ON src.namespace = r.namespace
      AND src.file_path = r.src_file_path
      AND src.symbol = r.src_symbol
     INNER JOIN scip_symbols dst
       ON dst.namespace = r.namespace
      AND dst.file_path = r.dst_file_path
      AND dst.symbol = r.dst_symbol
     WHERE r.namespace = ?1
       AND r.src_file_path = ?2
       AND dst.kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','EnumMember','Property','Constant','Field','Module',
         'Namespace','Package','Object','StaticMethod','TraitMethod',
         'AbstractMethod','ExtensionMethod','SingletonMethod','Variable',
         'Symbol','UnspecifiedKind'
       )
       AND lower(dst.display_name) = ?3
       AND (?4 = 'strictly_local'
            OR (src.sensitivity IN ('public', 'shareable')
                AND dst.sensitivity IN ('public', 'shareable')))
       AND (?5 = '' OR instr(lower(dst.symbol), ?5) > 0)
     LIMIT 16";

const SQL_FIND_SCIP_DEF_BY_LOWER_DN_AND_OWNER: &str = "SELECT symbol, kind, display_name
     FROM scip_symbols
     WHERE namespace = ?1
       AND kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','EnumMember','Property','Constant','Field','Module',
         'Namespace','Package','Object','StaticMethod','TraitMethod',
         'AbstractMethod','ExtensionMethod','SingletonMethod','Variable',
         'Symbol','UnspecifiedKind'
       )
       AND lower(display_name) = ?2
       AND (?3 = 'strictly_local' OR sensitivity IN ('public', 'shareable'))
       AND instr(lower(symbol), ?4) > 0
     LIMIT 16";

const SCIP_DN_CACHE_LIMIT: usize = 64;

/// Strictly Type/Module/Namespace owner check using `idx_scip_sym_ns_kind_lower_dn` so local
/// variables or struct fields (`body`, `meta`, `path`, `value`) never masquerade as symbol owners.
pub(super) const SQL_HAS_SCIP_OWNER_DEF: &str = "SELECT 1
     FROM scip_symbols
     WHERE namespace = ?1
       AND kind IN (
         'Struct','Class','Trait','Interface','Protocol','TypeClass',
         'Enum','Union','Type','TypeAlias','Module','Namespace','Package','Object'
       )
       AND lower(display_name) = ?2
       AND (?3 = 'strictly_local' OR sensitivity IN ('public', 'shareable'))
     LIMIT 1";

pub(crate) struct ScipDriftOutcome {
    pub(crate) status: ScipHealthStatus,
    pub(crate) detail: Option<String>,
    pub(crate) findings: Vec<AdrHealthFinding>,
}

fn is_ascii_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn commit_shas_match(indexed_sha: &str, head_sha: &str) -> bool {
    let a = indexed_sha.trim();
    let b = head_sha.trim();
    if !is_ascii_hex(a) || !is_ascii_hex(b) {
        return false;
    }
    let shared = a.len().min(b.len());
    (a.len() == b.len() || shared >= 7)
        && a.as_bytes()[..shared].eq_ignore_ascii_case(&b.as_bytes()[..shared])
}

pub(super) fn resolve_git_head_sha(ws_root: &std::path::Path) -> Option<String> {
    let GitCaptureOutcome::Ok(bytes) = run_git_bounded_capture(
        ws_root,
        &["rev-parse", "--verify", "HEAD"],
        GIT_HEAD_TIMEOUT,
        MAX_GIT_HEAD_BYTES,
    ) else {
        return None;
    };
    let s = String::from_utf8(bytes).ok()?;
    let trimmed = s.trim();
    (trimmed.len() >= 7 && is_ascii_hex(trimmed)).then(|| trimmed.to_string())
}

pub(super) fn query_scip_meta(
    conn: &Connection,
    namespace: &str,
) -> Result<Option<(String, String)>, String> {
    let parse_row =
        |r: &rusqlite::Row<'_>| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
    match conn
        .query_row(SQL_SCIP_META_BY_NS, params![namespace], parse_row)
        .optional()
    {
        Ok(m) => Ok(m),
        Err(e) if e.to_string().contains("no such column") => conn
            .query_row(SQL_SCIP_META_LEGACY, params![], parse_row)
            .optional()
            .map_err(|le| format!("query legacy scip_meta failed: {le}")),
        Err(e) if e.to_string().contains("no such table") => Ok(None),
        Err(e) => Err(format!("query scip_meta failed: {e}")),
    }
}

pub(super) struct ScipLookupCache<'a> {
    conn: &'a Connection,
    namespace: &'a str,
    egress: &'a str,
    rows_by_dn: HashMap<String, Vec<(String, String, String, String)>>,
    owner_def_cache: HashMap<String, bool>,
}

impl<'a> ScipLookupCache<'a> {
    pub(super) fn new(conn: &'a Connection, namespace: &'a str, egress: &'a str) -> Self {
        Self {
            conn,
            namespace,
            egress,
            rows_by_dn: HashMap::new(),
            owner_def_cache: HashMap::new(),
        }
    }

    pub(super) fn has_owner_def(&mut self, owner_lower: &str) -> bool {
        if let Some(&cached) = self.owner_def_cache.get(owner_lower) {
            return cached;
        }
        let found = self
            .conn
            .prepare_cached(SQL_HAS_SCIP_OWNER_DEF)
            .ok()
            .and_then(|mut stmt| {
                stmt.query_row(params![self.namespace, owner_lower, self.egress], |_| Ok(true))
                    .optional()
                    .ok()
                    .flatten()
            })
            .unwrap_or(false);
        self.owner_def_cache.insert(owner_lower.to_string(), found);
        found
    }

    fn lookup_lower(&mut self, lower_dn: &str) -> &[(String, String, String, String)] {
        if !self.rows_by_dn.contains_key(lower_dn) {
            let mut rows = Vec::new();
            if let Ok(mut stmt) = self.conn.prepare_cached(SQL_FIND_SCIP_DEF_BY_LOWER_DN)
                && let Ok(iter) = stmt.query_map(params![self.namespace, lower_dn, self.egress], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
            {
                for item in iter.flatten() {
                    rows.push(item);
                }
            }
            self.rows_by_dn.insert(lower_dn.to_string(), rows);
        }
        self.rows_by_dn
            .get(lower_dn)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub(super) fn has_symbol(&mut self, lower_dn: &str) -> bool {
        !self.lookup_lower(lower_dn).is_empty()
    }

    fn descriptor_has_owner(sym: &str, owner_lower: &str) -> bool {
        let stripped = strip_scip_symbol_prefix(sym).to_ascii_lowercase();
        // Split across all SCIP punctuation delimiters including `impl#[Type]method`, generic
        // `impl#[`Type<T>`]method`, trait impls, and polyglot `/#.:()` descriptors.
        stripped
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|seg| seg == owner_lower)
    }

    pub(super) fn has_qualified_member(&mut self, owner_lower: &str, member_lower: &str) -> bool {
        let rows = self.lookup_lower(member_lower);
        if rows.is_empty() {
            return false;
        }
        if rows.iter().any(|(sym, _, dn, _)| {
            dn.eq_ignore_ascii_case(member_lower) && Self::descriptor_has_owner(sym, owner_lower)
        }) {
            return true;
        }
        // If the cached lookup hit its cap (ubiquitous member name like `new`/`open`), run a
        // targeted owner-filtered indexed query so valid owners beyond row 64 never false-positive.
        if rows.len() >= SCIP_DN_CACHE_LIMIT
            && let Ok(mut stmt) = self
                .conn
                .prepare_cached(SQL_FIND_SCIP_DEF_BY_LOWER_DN_AND_OWNER)
            && let Ok(iter) = stmt.query_map(
                params![self.namespace, member_lower, self.egress, owner_lower],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(2)?)),
            )
        {
            for (sym, dn) in iter.flatten() {
                if dn.eq_ignore_ascii_case(member_lower)
                    && Self::descriptor_has_owner(&sym, owner_lower)
                {
                    return true;
                }
            }
        }
        false
    }

    pub(super) fn has_file_anchored_symbol(
        &mut self,
        file_path: &str,
        owner_lower: Option<&str>,
        ident_lower: &str,
    ) -> bool {
        let rows_len = {
            let rows = self.lookup_lower(ident_lower);
            if rows.is_empty() {
                return false;
            }
            for (sym, _, dn, fp) in rows {
                if fp == file_path
                    && dn.eq_ignore_ascii_case(ident_lower)
                    && owner_lower.is_none_or(|o| Self::descriptor_has_owner(sym, o))
                {
                    return true;
                }
            }
            rows.len()
        };

        let owner_filter = owner_lower.unwrap_or("");
        let matches_sql = |sql: &str| -> bool {
            if let Ok(mut stmt) = self.conn.prepare_cached(sql)
                && let Ok(iter) = stmt.query_map(
                    params![
                        self.namespace,
                        file_path,
                        ident_lower,
                        self.egress,
                        owner_filter
                    ],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
            {
                for (sym, dn) in iter.flatten() {
                    if dn.eq_ignore_ascii_case(ident_lower)
                        && owner_lower.is_none_or(|o| Self::descriptor_has_owner(&sym, o))
                    {
                        return true;
                    }
                }
            }
            false
        };

        // Check same-file definition first when the 64-row cache hit its cap (1 PK seek), then
        // check outgoing relationships in a single bounded query (`<= 2` queries worst case).
        if rows_len >= SCIP_DN_CACHE_LIMIT && matches_sql(SQL_FIND_SCIP_DEF_IN_FILE_BY_LOWER_DN) {
            return true;
        }
        matches_sql(SQL_FIND_SCIP_OUTGOING_REL_BY_LOWER_DN)
    }
}

/// Evaluate a single extracted [`SymbolProbe`] against `cache` and return its display string when
/// drifted (missing or disconnected from its anchored file).
pub(super) fn probe_drifted_display(
    cache: &mut ScipLookupCache<'_>,
    probe: &SymbolProbe,
    tracked_file_stems_lower: &HashSet<String>,
) -> Option<String> {
    match probe {
        SymbolProbe::Qualified {
            display,
            owner_lower,
            member_lower,
            has_outer_path_prefix,
        } => {
            let owner_in_ws = if *has_outer_path_prefix {
                cache.has_owner_def(owner_lower)
            } else {
                cache.has_owner_def(owner_lower)
                    || (display.contains("::") && tracked_file_stems_lower.contains(owner_lower))
            };
            (owner_in_ws && !cache.has_qualified_member(owner_lower, member_lower))
                .then(|| display.clone())
        }
        SymbolProbe::FileAnchored {
            display,
            file_path,
            owner_lower,
            ident_lower,
        } => (!cache.has_file_anchored_symbol(file_path, owner_lower.as_deref(), ident_lower))
            .then(|| display.clone()),
        SymbolProbe::Direct {
            display,
            ident_lower,
        } => (!cache.has_symbol(ident_lower)).then(|| display.clone()),
    }
}

pub(crate) fn check_scip_symbol_drift(
    adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    config: &AdrHealthConfig,
) -> Result<ScipDriftOutcome, AdrHealthError> {
    if !ws_ctx.has_git {
        return Ok(ScipDriftOutcome {
            status: ScipHealthStatus::HeadUnavailable,
            detail: Some("not a Git repository; SCIP freshness check skipped".to_string()),
            findings: Vec::new(),
        });
    }
    let Some(head_sha) = resolve_git_head_sha(&ws_ctx.canon_ws_root) else {
        return Ok(ScipDriftOutcome {
            status: ScipHealthStatus::HeadUnavailable,
            detail: Some("Git HEAD unavailable; SCIP freshness check skipped".to_string()),
            findings: Vec::new(),
        });
    };
    let Some(code_db_path) = config.code_db_path.as_deref() else {
        return Ok(ScipDriftOutcome {
            status: ScipHealthStatus::Absent,
            detail: None,
            findings: Vec::new(),
        });
    };

    let conn = match open_sqlite_readonly_wal_safe(
        code_db_path,
        config.expected_euid,
        config.allow_shm_create,
    ) {
        OpenRoOutcome::Opened(c) => c,
        OpenRoOutcome::Absent => {
            return Ok(ScipDriftOutcome {
                status: ScipHealthStatus::Absent,
                detail: None,
                findings: Vec::new(),
            });
        }
        OpenRoOutcome::SandboxRestricted(msg) => {
            return Ok(ScipDriftOutcome {
                status: ScipHealthStatus::SandboxRestricted,
                detail: Some(msg),
                findings: Vec::new(),
            });
        }
        OpenRoOutcome::Unreadable(msg) => {
            return Ok(ScipDriftOutcome {
                status: ScipHealthStatus::Unreadable,
                detail: Some(msg),
                findings: Vec::new(),
            });
        }
        OpenRoOutcome::Tamper(msg) => return Err(AdrHealthError::Tamper(msg)),
    };

    let Some((indexed_sha, _indexed_at)) = (match query_scip_meta(&conn, &config.namespace) {
        Ok(m) => m,
        Err(msg) => {
            return Ok(ScipDriftOutcome {
                status: ScipHealthStatus::Unreadable,
                detail: Some(msg),
                findings: Vec::new(),
            });
        }
    }) else {
        return Ok(ScipDriftOutcome {
            status: ScipHealthStatus::NotIndexed,
            detail: None,
            findings: Vec::new(),
        });
    };

    if !commit_shas_match(&indexed_sha, &head_sha) {
        let idx_short: String = indexed_sha.trim().chars().take(10).collect();
        let head_short: String = head_sha.chars().take(10).collect();
        return Ok(ScipDriftOutcome {
            status: ScipHealthStatus::StaleSkipped,
            detail: Some(format!(
                "scip_stale_skipped: indexed={idx_short} != HEAD={head_short}; run `cortex scip index`"
            )),
            findings: Vec::new(),
        });
    }

    let egress = normalize_retrieval_egress(&config.effective_egress);
    if egress != "strictly_local" {
        let has_cloud = match conn.query_row(
            SQL_HAS_CLOUD_VISIBLE_SCIP,
            params![&config.namespace],
            |r| r.get::<_, i64>(0),
        ) {
            Ok(v) => v != 0,
            Err(e) => {
                return Ok(ScipDriftOutcome {
                    status: ScipHealthStatus::Unreadable,
                    detail: Some(format!("failed probing cloud-visible SCIP rows: {e}")),
                    findings: Vec::new(),
                });
            }
        };
        if !has_cloud {
            return Ok(ScipDriftOutcome {
                status: ScipHealthStatus::LocalOnlySkipped,
                detail: Some(
                    "scip_local_only_skipped: 0 cloud-visible SCIP symbols under cloud_llm"
                        .to_string(),
                ),
                findings: Vec::new(),
            });
        }
        let has_local_only = match conn.query_row(
            SQL_HAS_LOCAL_ONLY_SCIP,
            params![&config.namespace],
            |r| r.get::<_, i64>(0),
        ) {
            Ok(v) => v != 0,
            Err(e) => {
                return Ok(ScipDriftOutcome {
                    status: ScipHealthStatus::Unreadable,
                    detail: Some(format!("failed probing local_only SCIP rows: {e}")),
                    findings: Vec::new(),
                });
            }
        };
        if has_local_only {
            return Ok(ScipDriftOutcome {
                status: ScipHealthStatus::PartialLocalOnlySkipped,
                detail: Some(
                    "scip_partial_local_only_skipped: local_only SCIP symbols hidden under cloud_llm; verify under strictly_local"
                        .to_string(),
                ),
                findings: Vec::new(),
            });
        }
    }

    let mut cache = ScipLookupCache::new(&conn, &config.namespace, egress);
    let mut total_probes = 0usize;
    let mut probes_truncated = false;
    let mut findings = Vec::new();

    for adr in adrs {
        if !adr.is_active_sealed {
            continue;
        }
        if total_probes >= MAX_TOTAL_CANDIDATES {
            probes_truncated = true;
            break;
        }
        let mut probes = BTreeSet::new();
        for line in extract_decision_lines(&adr.parsed_body) {
            extract_symbol_probes_from_line_with_dirs(
                line,
                &ws_ctx.tracked_top_dirs,
                &ws_ctx.tracked_dirs,
                &mut probes,
            );
            if probes.len() >= MAX_CANDIDATES_PER_ADR {
                break;
            }
        }
        let mut drifted = BTreeSet::new();
        for probe in probes.into_iter().take(MAX_CANDIDATES_PER_ADR) {
            if total_probes >= MAX_TOTAL_CANDIDATES {
                probes_truncated = true;
                break;
            }
            total_probes += 1;
            if let Some(display) =
                probe_drifted_display(&mut cache, &probe, &ws_ctx.tracked_file_stems_lower)
            {
                drifted.insert(display);
            }
        }

        if !drifted.is_empty() {
            let shown: Vec<String> = drifted.iter().take(MAX_DRIFTED_REPORTED).cloned().collect();
            let extra = drifted.len().saturating_sub(shown.len());
            let suffix = if extra > 0 {
                format!(" (+{extra} more)")
            } else {
                String::new()
            };
            findings.push(AdrHealthFinding {
                code: CODE_ADR_DRIFTED_SYMBOLS.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: None,
                path: Some(adr.rel_path.clone()),
                message: format!(
                    "cited symbol(s) missing from fresh SCIP index: {}{}",
                    shown.join(", "),
                    suffix
                ),
            });
        }
    }

    let mut detail = format!(
        "scip_fresh: commit={}",
        head_sha.chars().take(10).collect::<String>()
    );
    if probes_truncated {
        detail.push_str(&format!(
            "; symbol probe cap reached ({MAX_TOTAL_CANDIDATES})"
        ));
    }

    Ok(ScipDriftOutcome {
        status: ScipHealthStatus::Fresh,
        detail: Some(detail),
        findings,
    })
}
