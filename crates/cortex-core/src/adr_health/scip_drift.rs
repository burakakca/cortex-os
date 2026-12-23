//! Freshness-gated (`scip_meta.commit_sha == HEAD`) SCIP symbol drift detection
//! (`ADR_DRIFTED_SYMBOLS`) using bounded 3-column B-tree seeks and fail-closed `local_only`
//! isolation.

#![forbid(unsafe_code)]

use super::citations::{
    extract_anchored_file_citation_with_dirs, extract_decision_lines, for_each_inline_backtick_span,
    is_polyglot_file_extension,
};
use super::workspace_files::{
    GitCaptureOutcome, OpenRoOutcome, WorkspaceContext, open_sqlite_readonly_wal_safe,
    run_git_bounded_capture,
};
use super::{
    AdrHealthConfig, AdrHealthError, AdrHealthFinding, AdrHealthSeverity,
    CODE_ADR_DRIFTED_SYMBOLS, ParsedLocalAdr, ScipHealthStatus,
};
use crate::adr_registry::is_valid_adr_uid;
use crate::retrieval::normalize_retrieval_egress;
use crate::scip_prune::strip_scip_symbol_prefix;
use crate::scip_query::analyze_code_search_query;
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
pub(super) const SQL_FIND_SCIP_DEF_BY_LOWER_DN: &str = "SELECT symbol, kind, display_name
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SymbolProbe {
    /// Qualified `Owner::member` or `Owner.member` (only verified if `owner` is workspace-defined).
    Qualified {
        display: String,
        owner_lower: String,
        member_lower: String,
        has_outer_path_prefix: bool,
    },
    /// Standalone call-form function or file-paired symbol identifier.
    Direct { display: String, ident_lower: String },
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_all_caps_or_uid(s: &str) -> bool {
    if is_valid_adr_uid(s) && s.contains('-') {
        return true;
    }
    let has_alpha = s.chars().any(|c| c.is_ascii_alphabetic());
    has_alpha && !s.chars().any(|c| c.is_ascii_lowercase())
}

fn is_snake_or_camel_callable(ident: &str) -> bool {
    if ident.len() < 6 || is_all_caps_or_uid(ident) || !is_valid_ident(ident) {
        return false;
    }
    let has_lower = ident.chars().any(|c| c.is_ascii_lowercase());
    if !has_lower {
        return false;
    }
    if ident.contains('_') {
        return !ident.starts_with('_') && !ident.ends_with('_');
    }
    // Lowercase-leading camelCase (`verifySession`, `globMatchesPath`).
    ident.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && ident.chars().skip(1).any(|c| c.is_ascii_uppercase())
}

fn strip_call_parens(span: &str) -> (&str, bool) {
    let trimmed = span.trim();
    if let Some(open) = trimmed.find('(')
        && trimmed.ends_with(')')
    {
        let callee = trimmed[..open].trim();
        if !callee.is_empty() && !callee.chars().any(char::is_whitespace) {
            return (callee, true);
        }
    }
    (trimmed, false)
}

pub(super) fn extract_symbol_probes_from_line_with_dirs(
    line: &str,
    tracked_top_dirs: &HashSet<String>,
    tracked_dirs: &HashSet<String>,
    out: &mut BTreeSet<SymbolProbe>,
) {
    let mut spans: Vec<&str> = Vec::new();
    for_each_inline_backtick_span(line, |s| spans.push(s));
    let mut has_verified_file_on_line = false;

    for &raw_span in &spans {
        let trimmed = raw_span.trim();
        if trimmed.is_empty() || trimmed.len() > 160 {
            continue;
        }
        // Check `path/to/file.ext::SymbolName` syntax first.
        if let Some((path_part, sym_part)) = trimmed.split_once("::")
            && path_part.contains('/')
            && extract_anchored_file_citation_with_dirs(path_part, tracked_top_dirs, tracked_dirs)
                .is_some()
        {
            has_verified_file_on_line = true;
            let (sym_clean, _) = strip_call_parens(sym_part);
            let leaf = sym_clean.rsplit("::").next().unwrap_or(sym_clean);
            if is_valid_ident(leaf) && leaf.len() >= 4 && !is_all_caps_or_uid(leaf) {
                out.insert(SymbolProbe::Direct {
                    display: format!("{path_part}::{leaf}"),
                    ident_lower: leaf.to_ascii_lowercase(),
                });
            }
            continue;
        }
        if extract_anchored_file_citation_with_dirs(trimmed, tracked_top_dirs, tracked_dirs)
            .is_some()
        {
            has_verified_file_on_line = true;
            continue;
        }
        // Skip paths, flags, attributes, YAML key-values, quotes, and multi-word prose/CLI commands.
        let (core, is_call) = strip_call_parens(trimmed);
        if core.contains('/')
            || core.contains('\\')
            || core.starts_with('-')
            || core.starts_with('#')
            || core.starts_with('@')
            || core.chars().any(|c| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '[' | ']' | '{' | '}' | '=' | '$' | ';')
            })
        {
            continue;
        }

        // Analyze shape via `scip_query::analyze_code_search_query`.
        let spec = analyze_code_search_query(core, &[]);
        if spec.code_shaped_cores.is_empty()
            && spec.explicit_code_idents.is_empty()
            && spec.camel_code_idents.is_empty()
        {
            continue;
        }

        // 1. Qualified `Owner::member` (Rust/C++) or `Owner.member` (TS/JS/Java/Py/Go/C#).
        if let Some((lhs, rhs)) = core.rsplit_once("::") {
            let has_outer_path_prefix = lhs.contains("::");
            let owner = lhs.rsplit("::").next().unwrap_or(lhs);
            if is_valid_ident(owner)
                && is_valid_ident(rhs)
                && owner.len() >= 3
                && rhs.len() >= 4
                && !is_all_caps_or_uid(rhs)
            {
                out.insert(SymbolProbe::Qualified {
                    display: format!("{owner}::{rhs}"),
                    owner_lower: owner.to_ascii_lowercase(),
                    member_lower: rhs.to_ascii_lowercase(),
                    has_outer_path_prefix,
                });
            }
            continue;
        }
        if let Some((lhs, rhs)) = core.rsplit_once('.') {
            let has_outer_path_prefix = lhs.contains('.');
            let owner = lhs.rsplit('.').next().unwrap_or(lhs);
            // Require a PascalCase Type/Class owner (excluding lowercase local receivers like
            // `body.trim()` or `meta.is_file()`) and exclude filenames like `Cargo.toml`.
            let owner_pascal = owner.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && owner.chars().any(|c| c.is_ascii_lowercase());
            if owner_pascal
                && !is_polyglot_file_extension(rhs)
                && is_valid_ident(owner)
                && is_valid_ident(rhs)
                && owner.len() >= 3
                && rhs.len() >= 4
                && !is_all_caps_or_uid(rhs)
            {
                out.insert(SymbolProbe::Qualified {
                    display: format!("{owner}.{rhs}"),
                    owner_lower: owner.to_ascii_lowercase(),
                    member_lower: rhs.to_ascii_lowercase(),
                    has_outer_path_prefix,
                });
            }
            continue;
        }

        // 2. File-paired call-form function (`fn_name(...)` on a line that cites a verified
        // workspace file). Unanchored standalone calls (`starts_with()`, `current_dir()`) and
        // bare non-call prose/config tokens (`cloud_llm`, `denyWrite`) are skipped to avoid
        // stdlib and schema-value false positives.
        if has_verified_file_on_line && is_call && is_snake_or_camel_callable(core) {
            out.insert(SymbolProbe::Direct {
                display: format!("{core}()"),
                ident_lower: core.to_ascii_lowercase(),
            });
        }
    }
}

pub(super) struct ScipLookupCache<'a> {
    conn: &'a Connection,
    namespace: &'a str,
    egress: &'a str,
    rows_by_dn: HashMap<String, Vec<(String, String, String)>>,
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

    fn lookup_lower(&mut self, lower_dn: &str) -> &[(String, String, String)] {
        if !self.rows_by_dn.contains_key(lower_dn) {
            let mut rows = Vec::new();
            if let Ok(mut stmt) = self.conn.prepare_cached(SQL_FIND_SCIP_DEF_BY_LOWER_DN)
                && let Ok(iter) = stmt.query_map(params![self.namespace, lower_dn, self.egress], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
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
        if rows.iter().any(|(sym, _, dn)| {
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
            match probe {
                SymbolProbe::Qualified {
                    display,
                    owner_lower,
                    member_lower,
                    has_outer_path_prefix,
                } => {
                    // Verify `Owner` is a workspace-indexed Type/Module/Namespace (never a Field
                    // or Variable). For single-segment `module::fn` calls (`!has_outer_path_prefix`),
                    // also accept tracked workspace file stems (`guard_core::fn`).
                    let owner_in_ws = if has_outer_path_prefix {
                        cache.has_owner_def(&owner_lower)
                    } else {
                        cache.has_owner_def(&owner_lower)
                            || (display.contains("::")
                                && ws_ctx.tracked_file_stems_lower.contains(&owner_lower))
                    };
                    if !owner_in_ws {
                        continue;
                    }
                    if !cache.has_qualified_member(&owner_lower, &member_lower) {
                        drifted.insert(display);
                    }
                }
                SymbolProbe::Direct {
                    display,
                    ident_lower,
                } => {
                    if !cache.has_symbol(&ident_lower) {
                        drifted.insert(display);
                    }
                }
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
