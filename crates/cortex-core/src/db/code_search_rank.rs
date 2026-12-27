//! Polyglot SCIP symbol kind-priority ranking, candidate collection, FTS5 query construction,
//! and deterministic multi-target round-robin interleaving (`DF-317-04`).

#![forbid(unsafe_code)]

use super::code_search::CodeContextSymbolHit;
use super::code_search_paths::{active_path_boost_rank, normalize_rel_path};
use crate::scip_prune::{CodeSearchQuerySpec, strip_scip_symbol_prefix};
use rusqlite::{Connection, params};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

pub(super) const FTS_DEFS_FALLBACK_SQL: &str = "SELECT s.file_path, s.symbol, s.kind, s.display_name, s.doc_summary
     FROM scip_symbols_fts f
     CROSS JOIN scip_symbols s ON s.rowid = f.rowid
     WHERE f.scip_symbols_fts MATCH ?1
       AND s.namespace = ?2
       AND (?3 = 'strictly_local' OR s.sensitivity != 'local_only')
       AND s.kind NOT IN ('Reference', 'Local', 'Parameter')
       AND s.symbol NOT LIKE 'local %'
       AND s.symbol NOT LIKE '%/impl#[%]'
       AND s.symbol NOT LIKE '% impl#[%]'
       AND s.symbol NOT LIKE 'impl#[%]'
       AND NOT (lower(s.display_name) = 'crate'
         AND (s.symbol LIKE 'rust-analyzer %' OR s.symbol LIKE 'scip-rust %'))
     ORDER BY bm25(scip_symbols_fts, 1.0, 5.0, 1.5), s.rowid ASC
     LIMIT ?4";

pub(super) const SYM_PRIMARY_LIKE_SQL: &str = "SELECT file_path, symbol, kind, display_name, doc_summary
     FROM scip_symbols
     WHERE namespace = ?1
       AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
       AND kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
       AND symbol NOT LIKE 'local %'
       AND symbol NOT LIKE '%/impl#[%]'
       AND symbol NOT LIKE '% impl#[%]'
       AND symbol NOT LIKE 'impl#[%]'
       AND NOT (lower(display_name) = 'crate'
         AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
       AND (lower(display_name) LIKE ?3 OR lower(file_path) LIKE ?3)
     ORDER BY rowid ASC
     LIMIT ?4";

pub(super) const SYM_DEFS_LIKE_SQL: &str = "SELECT file_path, symbol, kind, display_name, doc_summary
     FROM scip_symbols
     WHERE namespace = ?1
       AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
       AND kind NOT IN ('Reference', 'Local', 'Parameter')
       AND symbol NOT LIKE 'local %'
       AND symbol NOT LIKE '%/impl#[%]'
       AND symbol NOT LIKE '% impl#[%]'
       AND symbol NOT LIKE 'impl#[%]'
       AND NOT (lower(display_name) = 'crate'
         AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
       AND (lower(display_name) LIKE ?3 OR lower(file_path) LIKE ?3)
     ORDER BY rowid ASC
     LIMIT ?4";

pub(super) const SELECT_OUTGOING_RELS_SQL: &str = "SELECT r.rel_kind, r.dst_file_path, r.dst_symbol
     FROM scip_relationships r
     LEFT JOIN scip_symbols dst
       ON dst.namespace = r.namespace
      AND dst.file_path = r.dst_file_path
      AND dst.symbol = r.dst_symbol
     WHERE r.namespace = ?1
       AND r.src_file_path = ?2
       AND r.src_symbol = ?3
       AND r.dst_symbol NOT LIKE 'local %'
       AND (?4 = 'strictly_local'
            OR (r.dst_file_path = '<external>' AND dst.sensitivity IS NULL)
            OR dst.sensitivity IN ('public', 'shareable'))
     ORDER BY
       CASE
         WHEN r.dst_file_path != '<external>' THEN 0
         WHEN lower(r.dst_symbol) LIKE 'rust-analyzer cargo core %'
           OR lower(r.dst_symbol) LIKE 'rust-analyzer cargo alloc %'
           OR lower(r.dst_symbol) LIKE 'rust-analyzer cargo std %'
           OR lower(r.dst_symbol) LIKE 'rust-analyzer cargo proc\\_macro %' ESCAPE '\\'
           OR lower(r.dst_symbol) LIKE 'rust-analyzer cargo test %'
           OR lower(r.dst_symbol) LIKE 'rust-analyzer cargo std\\_detect %' ESCAPE '\\'
           OR lower(r.dst_symbol) LIKE 'scip-rust cargo core %'
           OR lower(r.dst_symbol) LIKE 'scip-rust cargo alloc %'
           OR lower(r.dst_symbol) LIKE 'scip-rust cargo std %'
           OR lower(r.dst_symbol) LIKE 'scip-rust cargo proc\\_macro %' ESCAPE '\\'
           OR lower(r.dst_symbol) LIKE 'scip-rust cargo test %'
           OR lower(r.dst_symbol) LIKE 'scip-rust cargo std\\_detect %' ESCAPE '\\'
           OR lower(r.dst_symbol) LIKE '%rust-lang/rust/library/core%'
           OR lower(r.dst_symbol) LIKE '%rust-lang/rust/library/alloc%'
           OR lower(r.dst_symbol) LIKE '%rust-lang/rust/library/std%'
           OR lower(r.dst_symbol) LIKE 'core/%'
           OR lower(r.dst_symbol) LIKE 'alloc/%'
           OR lower(r.dst_symbol) LIKE 'std/%'
           OR lower(r.dst_symbol) LIKE 'std::%'
           OR lower(r.dst_symbol) LIKE 'scip-python python stdlib %'
           OR (lower(r.dst_symbol) LIKE 'scip-python python python %' AND lower(r.dst_symbol) LIKE '% builtins/%')
           OR lower(r.dst_symbol) LIKE 'builtins/%'
           OR lower(r.dst_symbol) LIKE '%/builtins/%'
           OR lower(r.dst_symbol) LIKE 'scip-go gomod github.com/golang/go %'
           OR lower(r.dst_symbol) LIKE 'scip-go gomod std %'
           OR lower(r.dst_symbol) LIKE 'builtin/%'
           OR (lower(r.dst_symbol) LIKE '%lib.es%' AND lower(r.dst_symbol) LIKE '%.d.ts%')
           OR (lower(r.dst_symbol) LIKE '%lib.dom%' AND lower(r.dst_symbol) LIKE '%.d.ts%')
           OR lower(r.dst_symbol) LIKE '%typescript/lib/lib.%'
         THEN 2
         ELSE 1
       END ASC,
       CASE r.rel_kind
         WHEN 'CALLS' THEN 0
         WHEN 'IMPLEMENTS' THEN 1
         WHEN 'EXPORTS' THEN 2
         WHEN 'TYPE_DEF' THEN 3
         WHEN 'TYPE_REF' THEN 4
         ELSE 5
       END ASC,
       CASE WHEN r.dst_file_path != r.src_file_path THEN 0 ELSE 1 END ASC,
       r.dst_file_path ASC,
       r.dst_symbol ASC
     LIMIT 24";

pub(super) fn collect_outgoing_rels(
    rel_stmt: &mut rusqlite::Statement<'_>,
    namespace: &str,
    file_path: &str,
    symbol: &str,
    effective_egress: &str,
) -> rusqlite::Result<Vec<String>> {
    rel_stmt
        .query_map(
            params![namespace, file_path, symbol, effective_egress],
            |row| {
                let rel_kind: String = row.get(0)?;
                let dst_file: String = row.get(1)?;
                let dst_sym: String = row.get(2)?;
                Ok(format!("{rel_kind} -> {dst_file}::{dst_sym}"))
            },
        )?
        .collect()
}

/// Retrieval source group for deterministic multi-target round-robin interleaving.
/// Explicit query targets (`PrimaryIdent`, `ExplicitPath`, `SecondaryProse`) outrank passive
/// active-path hits; query-matched symbols inside an active file (`ActivePathMatched`) outrank
/// unasked fallback injections from other open tabs (`ActivePath`), which in turn outrank
/// unrelated `General` fallback hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum TargetGroup {
    PrimaryIdent(usize),
    ExplicitPath(usize),
    SecondaryProse,
    ActivePathMatched,
    ActivePath(usize),
    General,
}

/// Lightweight SCIP search candidate held before ranking, round-robin interleaving, truncation,
/// and deferred 1-hop relationship lookup.
#[derive(Debug, Clone)]
pub(crate) struct RankedCodeCandidate {
    pub(crate) file_path: String,
    pub(crate) symbol: String,
    pub(crate) kind: String,
    pub(crate) display_name: String,
    pub(crate) doc_summary: Option<String>,
    pub(crate) group: TargetGroup,
    pub(crate) ord: usize,
}

/// Deduplicating candidate collector tracking insertion order across retrieval phases.
pub(crate) struct CandidateCollector {
    seen: HashSet<(String, String)>,
    candidates: Vec<RankedCodeCandidate>,
    next_ord: usize,
}

impl CandidateCollector {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            seen: HashSet::with_capacity(capacity),
            candidates: Vec::with_capacity(capacity),
            next_ord: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.candidates.len()
    }

    pub(crate) fn seen_len(&self) -> usize {
        self.seen.len()
    }

    pub(crate) fn contains_symbol(&self, file_path: &str, symbol: &str) -> bool {
        self.seen
            .contains(&(file_path.to_string(), symbol.to_string()))
    }

    pub(crate) fn push_unique(
        &mut self,
        file_path: String,
        symbol: String,
        kind: String,
        display_name: String,
        doc_summary: Option<String>,
        group: TargetGroup,
    ) -> bool {
        if !self.seen.insert((file_path.clone(), symbol.clone())) {
            return false;
        }
        let ord = self.next_ord;
        self.next_ord += 1;
        self.candidates.push(RankedCodeCandidate {
            file_path,
            symbol,
            kind,
            display_name,
            doc_summary,
            group,
            ord,
        });
        true
    }

    pub(crate) fn covered_files_lower(&self) -> HashSet<String> {
        self.candidates
            .iter()
            .map(|cand| crate::util::lower_token(&cand.file_path.trim().replace('\\', "/")))
            .collect()
    }

    /// Returns `true` when `collector` already holds a strong candidate (`kind` tier `<= 1` or
    /// explicitly named symbol) matching `active_path` at exact/suffix rank `0`.
    pub(crate) fn has_strong_active_path_match(
        &self,
        active_path: &str,
        spec: &CodeSearchQuerySpec,
    ) -> bool {
        let single = [active_path.to_string()];
        self.candidates.iter().any(|cand| {
            active_path_boost_rank(&cand.file_path, &single) == 0
                && (scip_kind_priority_tier(&cand.kind) <= 1
                    || spec.explicitly_names_symbol(&cand.symbol, &cand.display_name))
        })
    }

    pub(crate) fn into_candidates(self) -> Vec<RankedCodeCandidate> {
        self.candidates
    }
}

fn build_single_fts5_token_clause(
    tok: &str,
    allow_prefix: bool,
    norm_buf: &mut String,
) -> Option<String> {
    crate::util::lower_token_into(tok, norm_buf);
    let parts: Vec<&str> = norm_buf
        .split('_')
        .filter(|part| {
            !part.is_empty()
                && part.chars().any(char::is_alphanumeric)
                && part
                    .chars()
                    .all(|ch| crate::util::is_unicode_token_char(ch, false))
        })
        .collect();
    if parts.is_empty() {
        return None;
    }
    let format_part = |p: &str| {
        let escaped = p.replace('"', "\"\"");
        if allow_prefix && p.chars().count() >= 4 {
            format!("\"{escaped}\"*")
        } else {
            format!("\"{escaped}\"")
        }
    };
    let part_clauses: Vec<String> = parts
        .iter()
        .map(|&part| {
            if part.contains('\u{0131}') {
                let folded = part.replace('\u{0131}', "i");
                format!("({} OR {})", format_part(part), format_part(&folded))
            } else {
                format_part(part)
            }
        })
        .collect();
    if part_clauses.len() == 1 {
        part_clauses.into_iter().next()
    } else {
        Some(format!("({})", part_clauses.join(" AND ")))
    }
}

/// Build an FTS5 `MATCH` expression joining `tokens` with `OR` (and `AND` within snake_case parts).
/// Cleans Turkish dotted-`i` (`i\u{0307}` -> `i`), preserves non-precomposable Unicode combining marks,
/// and emits an `'i'`-folded companion when a part contains Turkish dotless `'ı'` (`U+0131`) so
/// `unicode61 remove_diacritics 2` matches both dotted and ASCII-transliterated symbol names.
pub(crate) fn build_combined_fts5_query(
    tokens: &[String],
    allow_prefix_for: impl Fn(&str) -> bool,
) -> Option<String> {
    let mut token_clauses = Vec::with_capacity(tokens.len());
    let mut norm_buf = String::with_capacity(32);
    for tok in tokens {
        if let Some(clause) =
            build_single_fts5_token_clause(tok, allow_prefix_for(tok), &mut norm_buf)
        {
            token_clauses.push(clause);
        }
    }
    if token_clauses.is_empty() {
        None
    } else {
        Some(token_clauses.join(" OR "))
    }
}

/// Build a non-prefix FTS5 `AND` expression matching both `parent` and `leaf` for `::`-qualified
/// identifiers (e.g. `SqlitePool::acquire`, `db::acquire`), preserving Turkish dotless-`ı` parity.
pub(crate) fn build_fts5_and_pair_query(parent: &str, leaf: &str) -> Option<String> {
    let mut norm_buf = String::with_capacity(32);
    let parent_clause = build_single_fts5_token_clause(parent, false, &mut norm_buf)?;
    let leaf_clause = build_single_fts5_token_clause(leaf, false, &mut norm_buf)?;
    if parent_clause == leaf_clause {
        Some(leaf_clause)
    } else {
        Some(format!("({parent_clause}) AND ({leaf_clause})"))
    }
}

/// Language-agnostic SCIP symbol kind priority tier:
/// - `0`: primary code definitions (`Function`, `Method`, `Constructor`, `Macro`, `Struct`,
///   `Class`, `Trait`, `Interface`, `Protocol`, `TypeClass`, `Enum`, `Union`, `Type`,
///   `TypeAlias`, `AssociatedType`)
/// - `1`: member/value declarations (`EnumMember`, `Property`, `Symbol`)
/// - `2`: constants and structural containers (`Constant`, `Module`, `Namespace`, `Package`,
///   `File`, `UnspecifiedKind`, `TypeParameter`, etc.)
pub(crate) fn scip_kind_priority_tier(kind: &str) -> u8 {
    match kind.trim() {
        "Function" | "Method" | "Constructor" | "Macro" | "Struct" | "Class" | "Trait"
        | "Interface" | "Protocol" | "TypeClass" | "Enum" | "Union" | "Type" | "TypeAlias"
        | "AssociatedType" => 0,
        "EnumMember" | "Property" | "Symbol" => 1,
        _ => 2,
    }
}

fn candidate_sort_key(
    candidate: &RankedCodeCandidate,
    norm_active: &[String],
    spec: &CodeSearchQuerySpec,
) -> (u8, bool, u8, usize) {
    let active_rank = if norm_active.is_empty() {
        2u8
    } else {
        active_path_boost_rank(&candidate.file_path, norm_active)
    };
    let explicit_sym = spec.explicitly_names_symbol(&candidate.symbol, &candidate.display_name);
    let effective_kind_tier = if explicit_sym {
        0u8
    } else {
        scip_kind_priority_tier(&candidate.kind)
    };
    (
        active_rank,
        !explicit_sym,
        effective_kind_tier,
        candidate.ord,
    )
}

/// Maximum non-explicit symbols emitted per file in the initial diversity round; incrementally
/// relaxed (`3, 4, ...`) only when fewer than `limit` total candidates survive so single-file
/// queries still backfill cleanly.
const MAX_NON_EXPLICIT_PER_FILE: usize = 2;

/// Extract the owning type descriptor prefix before a non-trailing `#` outside backticks
/// (e.g. `db/impl#[SqlitePool]`, `db/impl#[MyStruct][Display]`, or
/// `src/\`client.ts\`/LedgerClient`), returning `None` for standalone functions and type
/// declarations (`Type#`).
fn scip_member_owner_prefix(stripped_sym: &str) -> Option<&str> {
    let mut in_ticks = false;
    let bytes = stripped_sym.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'`' {
            in_ticks = !in_ticks;
        } else if !in_ticks && b == b'#' && idx + 1 < bytes.len() {
            // For Rust `impl#[Type]method().` and trait impls `impl#[Type][Trait]method().`,
            // include every consecutive balanced `[...]` group so distinct structs and distinct
            // trait impls in the same file (`Display` vs `Debug`) keep distinct owners.
            let mut cursor = idx + 1;
            while cursor < bytes.len() && bytes[cursor] == b'[' {
                match crate::scip_ingest_format::find_matching_close_bracket_outside_ticks(
                    stripped_sym,
                    cursor,
                ) {
                    Some(close_idx) => cursor = close_idx + 1,
                    None => break,
                }
            }
            if cursor > idx + 1 {
                return Some(&stripped_sym[..cursor]);
            }
            return Some(&stripped_sym[..idx]);
        }
    }
    None
}

/// Returns `true` when two workspace-relative file paths belong to the same directory, a
/// parent-module / submodule pair (`db.rs` + `db/revoked.rs`), or the same crate/package root
/// (`>= 2` shared leading directory components).
fn files_share_package_or_dir_prefix(fp_a: &str, fp_b: &str) -> bool {
    fn dir_of(p: &str) -> &str {
        p.rsplit_once('/').map_or("", |(d, _)| d)
    }
    fn stem_of(p: &str) -> &str {
        match p.rsplit_once('.') {
            Some((prefix, ext)) if !ext.contains('/') => prefix,
            _ => p,
        }
    }
    let dir_a = dir_of(fp_a);
    let dir_b = dir_of(fp_b);
    if dir_a == dir_b {
        return true;
    }
    let stem_a = stem_of(fp_a);
    let stem_b = stem_of(fp_b);
    if dir_b == stem_a
        || dir_b
            .strip_prefix(stem_a)
            .is_some_and(|rest| rest.starts_with('/'))
        || dir_a == stem_b
        || dir_a
            .strip_prefix(stem_b)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        return true;
    }
    let shared_dirs = dir_a
        .split('/')
        .filter(|s| !s.is_empty())
        .zip(dir_b.split('/').filter(|s| !s.is_empty()))
        .take_while(|(a, b)| a == b)
        .count();
    shared_dirs >= 2
}

/// Strip any derived `[Type]` impl prefix (`scip_ingest::derive_display_name`) for dedup keying.
fn canonical_dedup_display_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with('[')
        && let Some(rest) = trimmed.rsplit(']').next()
        && !rest.trim().is_empty()
    {
        return rest.trim();
    }
    trimmed
}

fn is_container_kind(kind: &str) -> bool {
    let k = kind.trim();
    k.eq_ignore_ascii_case("Module")
        || k.eq_ignore_ascii_case("Namespace")
        || k.eq_ignore_ascii_case("Package")
        || k.eq_ignore_ascii_case("File")
}

/// Polyglot wrapper/impl preference tier (lower is preferred on same-name near-duplicate collapse):
/// - `0`: standalone definition (free `Function`, `Struct`, `Class`, `Interface`, etc.)
/// - `1`: type-owned member/method (`Type#method().`, `kind == "Method"`)
/// - `2`: Rust inherent `impl#[Type]method().` wrapper
/// - `3`: structural container (`Module`, `Namespace`, `Package`, `File`) — never beats real code
fn wrapper_impl_tier(symbol: &str, kind: &str) -> u8 {
    if is_container_kind(kind) {
        return 3;
    }
    let stripped = strip_scip_symbol_prefix(symbol);
    if stripped.contains("impl#[") {
        2
    } else if kind.trim().eq_ignore_ascii_case("Method")
        || scip_member_owner_prefix(stripped).is_some()
    {
        1
    } else {
        0
    }
}

fn is_callable_kind(kind: &str) -> bool {
    matches!(kind.trim(), "Function" | "Method")
}

fn is_specific_compound_ident(disp: &str) -> bool {
    if disp.chars().count() < 12 {
        return false;
    }
    if disp.contains('_') {
        return true;
    }
    let mut prev_lower = false;
    for ch in disp.chars() {
        if prev_lower && ch.is_ascii_uppercase() {
            return true;
        }
        prev_lower = ch.is_ascii_lowercase();
    }
    false
}

fn is_explicit_target_group(group: TargetGroup) -> bool {
    matches!(
        group,
        TargetGroup::PrimaryIdent(_) | TargetGroup::ExplicitPath(_)
    )
}

fn is_explicit_band_group(group: TargetGroup) -> bool {
    matches!(
        group,
        TargetGroup::PrimaryIdent(_) | TargetGroup::ExplicitPath(_) | TargetGroup::SecondaryProse
    )
}

fn should_collapse_same_name_pair(
    a: &RankedCodeCandidate,
    b: &RankedCodeCandidate,
    spec: &CodeSearchQuerySpec,
) -> bool {
    // Never collapse two candidates matched by two distinct explicit query targets, or by two
    // distinct explicit `Type::method` qualifiers (`compare A::open_in_memory and B::open_in_memory`),
    // or by two distinct explicitly named file paths.
    if is_explicit_target_group(a.group) && is_explicit_target_group(b.group) && a.group != b.group
    {
        return false;
    }
    let owner_a = scip_member_owner_prefix(strip_scip_symbol_prefix(&a.symbol));
    let owner_b = scip_member_owner_prefix(strip_scip_symbol_prefix(&b.symbol));
    if spec.matches_explicit_qualified_parent(&a.symbol, &a.display_name)
        && spec.matches_explicit_qualified_parent(&b.symbol, &b.display_name)
        && owner_a != owner_b
    {
        return false;
    }
    let fp_a = crate::util::lower_token(&normalize_rel_path(&a.file_path));
    let fp_b = crate::util::lower_token(&normalize_rel_path(&b.file_path));
    if fp_a != fp_b
        && spec.matches_explicit_path(&a.file_path)
        && spec.matches_explicit_path(&b.file_path)
    {
        return false;
    }

    let disp_a = canonical_dedup_display_name(&a.display_name);
    let disp_b = canonical_dedup_display_name(&b.display_name);
    let tier_a = wrapper_impl_tier(&a.symbol, &a.kind);
    let tier_b = wrapper_impl_tier(&b.symbol, &b.kind);

    if fp_a == fp_b {
        // Same-file collapse: collapse structural containers (`Module`, `Namespace`, `Package`,
        // `File`) with same-name definitions, exact-case callables sharing the same owner,
        // specific compound standalone+wrapper pairs, or same-owner duplicate non-callables.
        // Never collapse `struct Config` + `fn config()`, short generic `fn open()` with
        // type-owned `FileStore#open()`, or distinct-owner non-callables (`StatusA::Active` vs
        // `StatusB::Active`).
        if tier_a == 3 || tier_b == 3 {
            return true;
        }
        if disp_a != disp_b {
            return false;
        }
        if is_callable_kind(&a.kind) && is_callable_kind(&b.kind) {
            return owner_a == owner_b
                || ((tier_a == 0) != (tier_b == 0) && is_specific_compound_ident(disp_a));
        }
        return !is_callable_kind(&a.kind)
            && !is_callable_kind(&b.kind)
            && owner_a == owner_b
            && a.kind.trim().eq_ignore_ascii_case(b.kind.trim());
    }

    // Rule D2 (cross-file): collapse ONLY genuine standalone-vs-wrapper pairs within the same
    // package/module hierarchy carrying a specific compound identifier (`>= 12` chars with `_` or
    // CamelCase), preserving short generic free functions (`open`, `parse`) and distinct
    // cross-crate/cross-service implementations of the same method name.
    disp_a == disp_b
        && (tier_a == 0) != (tier_b == 0)
        && is_callable_kind(&a.kind)
        && is_callable_kind(&b.kind)
        && is_specific_compound_ident(disp_a)
        && files_share_package_or_dir_prefix(&fp_a, &fp_b)
}

fn dedup_winner_key(
    c: &RankedCodeCandidate,
    norm_active: &[String],
    spec: &CodeSearchQuerySpec,
) -> (bool, bool, bool, bool, u8, u8, bool, Reverse<usize>, usize) {
    let qual = spec.matches_explicit_qualified_parent(&c.symbol, &c.display_name);
    let exp_path = spec.matches_explicit_path(&c.file_path);
    let active_exact =
        !norm_active.is_empty() && active_path_boost_rank(&c.file_path, norm_active) == 0;
    // Always demote structural containers (`Module`, `Namespace`, `Package`, `File`) behind real
    // code definitions regardless of parent qualification or path match.
    let kind_tier = scip_kind_priority_tier(&c.kind);
    let wrap_tier = wrapper_impl_tier(&c.symbol, &c.kind);
    let doc_len = c.doc_summary.as_deref().map_or(0, |d| d.trim().len());
    (
        wrap_tier == 3,
        !qual,
        !exp_path,
        !active_exact,
        kind_tier,
        wrap_tier,
        doc_len == 0,
        Reverse(doc_len),
        c.ord,
    )
}

/// Collapse polyglot same-name wrapper/impl near-duplicates (e.g. `db/revoked/search_*` +
/// `db/impl#[SqlitePool]search_*`) deterministically (`BTreeMap`) while keeping distinct generic
/// methods, distinct cross-file implementations, and explicit `Type::method` / file-path overrides.
fn dedup_wrapper_impl_near_duplicates(
    candidates: Vec<RankedCodeCandidate>,
    norm_active: &[String],
    spec: &CodeSearchQuerySpec,
) -> Vec<RankedCodeCandidate> {
    if candidates.len() <= 1 {
        return candidates;
    }
    let mut by_name: BTreeMap<String, Vec<RankedCodeCandidate>> = BTreeMap::new();
    let mut out = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let key = crate::util::lower_token(canonical_dedup_display_name(&cand.display_name));
        if key.is_empty() {
            out.push(cand);
        } else {
            by_name.entry(key).or_default().push(cand);
        }
    }
    for (_, mut group) in by_name {
        if group.len() == 1 {
            out.push(group.pop().unwrap());
            continue;
        }
        group.sort_by_key(|c| dedup_winner_key(c, norm_active, spec));
        let mut survivors: Vec<RankedCodeCandidate> = Vec::with_capacity(group.len());
        for cand in group {
            if let Some(existing) = survivors
                .iter_mut()
                .find(|surv| should_collapse_same_name_pair(surv, &cand, spec))
            {
                existing.group = existing.group.min(cand.group);
                existing.ord = existing.ord.min(cand.ord);
            } else {
                survivors.push(cand);
            }
        }
        out.extend(survivors);
    }
    out
}

fn drain_band_file_diverse(
    mut ordered_queues: Vec<VecDeque<RankedCodeCandidate>>,
    spec: &CodeSearchQuerySpec,
    limit: usize,
    per_file_counts: &mut HashMap<String, usize>,
    out: &mut Vec<RankedCodeCandidate>,
) {
    let mut file_cap = MAX_NON_EXPLICIT_PER_FILE;
    while out.len() < limit && !ordered_queues.is_empty() {
        let mut deferred: Vec<VecDeque<RankedCodeCandidate>> =
            ordered_queues.iter().map(|_| VecDeque::new()).collect();
        loop {
            let mut progressed = false;
            for (q_idx, queue) in ordered_queues.iter_mut().enumerate() {
                while let Some(cand) = queue.pop_front() {
                    let norm_fp = crate::util::lower_token(&normalize_rel_path(&cand.file_path));
                    let is_explicit =
                        spec.explicitly_names_symbol(&cand.symbol, &cand.display_name);
                    let count = per_file_counts.get(&norm_fp).copied().unwrap_or(0);
                    if is_explicit || count < file_cap {
                        *per_file_counts.entry(norm_fp).or_insert(0) += 1;
                        out.push(cand);
                        progressed = true;
                        break;
                    }
                    deferred[q_idx].push_back(cand);
                }
                if out.len() >= limit {
                    break;
                }
            }
            if out.len() >= limit || !progressed {
                break;
            }
        }
        if out.len() >= limit || deferred.iter().all(VecDeque::is_empty) {
            break;
        }
        ordered_queues = deferred;
        file_cap += 1;
    }
}

/// Deduplicate wrapper/impl near-duplicates, sort within each [`TargetGroup`], and run two-band
/// incremental-cap file-diverse round-robin interleaving: explicit query targets (`PrimaryIdent`,
/// `ExplicitPath`, `SecondaryProse`) drain completely before passive `ActivePathMatched` /
/// `ActivePath` / `General` queues so unrelated open IDE tabs never displace explicit query
/// symbols, and query-matched symbols in active files outrank unmatched open tabs.
pub(crate) fn rank_and_interleave_candidates(
    candidates: Vec<RankedCodeCandidate>,
    norm_active: &[String],
    spec: &CodeSearchQuerySpec,
    limit: usize,
) -> Vec<RankedCodeCandidate> {
    if candidates.is_empty() || limit == 0 {
        return Vec::new();
    }
    let deduped = dedup_wrapper_impl_near_duplicates(candidates, norm_active, spec);
    let mut grouped: BTreeMap<TargetGroup, Vec<RankedCodeCandidate>> = BTreeMap::new();
    for mut candidate in deduped {
        if candidate.group == TargetGroup::General
            && !norm_active.is_empty()
            && active_path_boost_rank(&candidate.file_path, norm_active) == 0
        {
            candidate.group = TargetGroup::ActivePathMatched;
        }
        grouped.entry(candidate.group).or_default().push(candidate);
    }

    let mut explicit_queues: Vec<VecDeque<RankedCodeCandidate>> = Vec::new();
    let mut passive_queues: Vec<VecDeque<RankedCodeCandidate>> = Vec::new();
    for (group, mut items) in grouped {
        items.sort_by_key(|cand| candidate_sort_key(cand, norm_active, spec));
        let queue = VecDeque::from(items);
        if is_explicit_band_group(group) {
            explicit_queues.push(queue);
        } else {
            passive_queues.push(queue);
        }
    }

    let mut out = Vec::with_capacity(limit);
    let mut per_file_counts: HashMap<String, usize> = HashMap::new();
    drain_band_file_diverse(explicit_queues, spec, limit, &mut per_file_counts, &mut out);
    drain_band_file_diverse(passive_queues, spec, limit, &mut per_file_counts, &mut out);
    out
}

/// Hydrate final ranked/interleaved winners (`<= limit`) with deferred 1-hop SCIP relationships.
pub(crate) fn hydrate_ranked_hits(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    winners: Vec<RankedCodeCandidate>,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    if winners.is_empty() {
        return Ok(Vec::new());
    }
    let mut rel_stmt = conn.prepare_cached(SELECT_OUTGOING_RELS_SQL)?;
    let mut hits = Vec::with_capacity(winners.len());
    for winner in winners {
        let outgoing_relations = collect_outgoing_rels(
            &mut rel_stmt,
            namespace,
            &winner.file_path,
            &winner.symbol,
            effective_egress,
        )?;
        hits.push(CodeContextSymbolHit {
            file_path: winner.file_path,
            symbol: winner.symbol,
            kind: winner.kind,
            display_name: winner.display_name,
            doc_summary: winner.doc_summary,
            outgoing_relations,
        });
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scip_prune::analyze_code_search_query;

    #[test]
    fn polyglot_kind_priority_tiers_classify_primary_members_and_containers() {
        for primary in [
            "Function",
            "Method",
            "Constructor",
            "Macro",
            "Struct",
            "Class",
            "Trait",
            "Interface",
            "Enum",
            "Type",
            "TypeAlias",
        ] {
            assert_eq!(
                scip_kind_priority_tier(primary),
                0,
                "expected tier 0 for {primary}"
            );
        }
        for member in ["EnumMember", "Property", "Symbol"] {
            assert_eq!(
                scip_kind_priority_tier(member),
                1,
                "expected tier 1 for {member}"
            );
        }
        for secondary in [
            "Constant",
            "Module",
            "Namespace",
            "Package",
            "File",
            "UnspecifiedKind",
            "TypeParameter",
        ] {
            assert_eq!(
                scip_kind_priority_tier(secondary),
                2,
                "expected tier 2 for {secondary}"
            );
        }
    }

    #[test]
    fn round_robin_interleaves_groups_and_preserves_explicit_constant_override() {
        let spec = analyze_code_search_query(
            "check crates/cortex-core/src/bpe_budget.rs and execute_macos_seatbelt_scip",
            &[],
        );
        let candidates = vec![
            RankedCodeCandidate {
                file_path: "crates/cortex-cli/src/scip_runner/exec.rs".to_string(),
                symbol: "scip_runner/exec/execute_macos_seatbelt_scip().".to_string(),
                kind: "Function".to_string(),
                display_name: "execute_macos_seatbelt_scip".to_string(),
                doc_summary: None,
                group: TargetGroup::PrimaryIdent(0),
                ord: 0,
            },
            RankedCodeCandidate {
                file_path: "crates/cortex-core/src/bpe_budget.rs".to_string(),
                symbol: "bpe_budget/DEFAULT_HOOK_TOKEN_BUDGET.".to_string(),
                kind: "Constant".to_string(),
                display_name: "DEFAULT_HOOK_TOKEN_BUDGET".to_string(),
                doc_summary: None,
                group: TargetGroup::ExplicitPath(0),
                ord: 1,
            },
            RankedCodeCandidate {
                file_path: "crates/cortex-core/src/bpe_budget.rs".to_string(),
                symbol: "bpe_budget/distill_stage2_body_bytes_detailed().".to_string(),
                kind: "Function".to_string(),
                display_name: "distill_stage2_body_bytes_detailed".to_string(),
                doc_summary: None,
                group: TargetGroup::ExplicitPath(0),
                ord: 2,
            },
        ];
        let ranked = rank_and_interleave_candidates(candidates, &[], &spec, 2);
        let names: Vec<&str> = ranked.iter().map(|c| c.display_name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "execute_macos_seatbelt_scip",
                "distill_stage2_body_bytes_detailed"
            ]
        );
    }

    #[test]
    fn fix4c_explicit_targets_outrank_active_path_and_single_queue_enforces_per_file_diversity() {
        assert!(TargetGroup::PrimaryIdent(0) < TargetGroup::ExplicitPath(0));
        assert!(TargetGroup::ExplicitPath(0) < TargetGroup::SecondaryProse);
        assert!(TargetGroup::SecondaryProse < TargetGroup::ActivePath(0));
        assert!(TargetGroup::ActivePath(0) < TargetGroup::General);

        // Single-queue diversity: 3 files with 3+3+2 symbols, limit = 6 -> 2 per file (not 3+3+0).
        let spec = analyze_code_search_query("review database transaction handlers", &[]);
        let mk = |fp: &str, name: &str, ord: usize| RankedCodeCandidate {
            file_path: fp.to_string(),
            symbol: format!("app {fp}/{name}()."),
            kind: "Function".to_string(),
            display_name: name.to_string(),
            doc_summary: Some("Handler doc.".to_string()),
            group: TargetGroup::General,
            ord,
        };
        let single_q = vec![
            mk("src/a.rs", "a1", 0),
            mk("src/a.rs", "a2", 1),
            mk("src/a.rs", "a3", 2),
            mk("src/b.rs", "b1", 3),
            mk("src/b.rs", "b2", 4),
            mk("src/b.rs", "b3", 5),
            mk("src/c.rs", "c1", 6),
            mk("src/c.rs", "c2", 7),
        ];
        let ranked = rank_and_interleave_candidates(single_q, &[], &spec, 6);
        let names: Vec<&str> = ranked.iter().map(|c| c.display_name.as_str()).collect();
        assert_eq!(names, vec!["a1", "a2", "b1", "b2", "c1", "c2"]);

        // Single-file explicit query still backfills cleanly beyond cap=2.
        let single_file_spec = analyze_code_search_query("check src/a.rs", &[]);
        let single_file = vec![
            mk("src/a.rs", "a1", 0),
            mk("src/a.rs", "a2", 1),
            mk("src/a.rs", "a3", 2),
        ];
        let backfilled = rank_and_interleave_candidates(single_file, &[], &single_file_spec, 3);
        assert_eq!(
            backfilled.iter().map(|c| c.display_name.as_str()).collect::<Vec<_>>(),
            vec!["a1", "a2", "a3"]
        );
    }

    #[test]
    fn fix4c_wrapper_impl_dedup_collapses_polyglot_wrappers_and_keeps_distinct_generic_methods() {
        let mk_sym = |fp: &str, sym: &str, kind: &str, disp: &str, doc: Option<&str>, ord: usize| {
            RankedCodeCandidate {
                file_path: fp.to_string(),
                symbol: sym.to_string(),
                kind: kind.to_string(),
                display_name: disp.to_string(),
                doc_summary: doc.map(ToOwned::to_owned),
                group: TargetGroup::PrimaryIdent(0),
                ord,
            }
        };

        // 1. Rust standalone `db/revoked/search_revoked_decisions_strict` wins over `db/impl#[SqlitePool]`.
        let spec = analyze_code_search_query("inspect search_revoked_decisions_strict", &[]);
        let rust_pair = vec![
            mk_sym(
                "crates/cortex-core/src/db.rs",
                "rust-analyzer cargo cortex-core 3.19.0 db/impl#[SqlitePool]search_revoked_decisions_strict().",
                "Method",
                "search_revoked_decisions_strict",
                Some("Short forwarding wrapper."),
                0,
            ),
            mk_sym(
                "crates/cortex-core/src/db/revoked.rs",
                "rust-analyzer cargo cortex-core 3.19.0 db/revoked/search_revoked_decisions_strict().",
                "Function",
                "search_revoked_decisions_strict",
                Some("Full strict relevance-gated revoked decision lookup implementation."),
                1,
            ),
        ];
        let deduped = rank_and_interleave_candidates(rust_pair.clone(), &[], &spec, 4);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].file_path, "crates/cortex-core/src/db/revoked.rs");

        // 2. Explicit `SqlitePool::search_revoked_decisions_strict` flips winner to `db.rs`!
        let qual_spec =
            analyze_code_search_query("inspect SqlitePool::search_revoked_decisions_strict", &[]);
        let qual_deduped = rank_and_interleave_candidates(rust_pair, &[], &qual_spec, 4);
        assert_eq!(qual_deduped.len(), 1);
        assert_eq!(qual_deduped[0].file_path, "crates/cortex-core/src/db.rs");

        // 3. Polyglot TypeScript standalone vs class method collapses cleanly, while unrelated
        //    short generic methods (`FileStore#open` vs `MemoryStore#open`) stay separate!
        let ts_spec = analyze_code_search_query("check settleInvoice and open", &[]);
        let poly = vec![
            mk_sym(
                "services/payments/client.ts",
                "scip-typescript npm pay 1.0 src/`client.ts`/LedgerClient#settleInvoice().",
                "Method",
                "settleInvoice",
                None,
                0,
            ),
            mk_sym(
                "services/payments/ledger.ts",
                "scip-typescript npm pay 1.0 src/`ledger.ts`/settleInvoice().",
                "Function",
                "settleInvoice",
                Some("Core ledger settlement."),
                1,
            ),
            mk_sym(
                "src/file_store.rs",
                "rust-analyzer cargo app 1.0 file_store/FileStore#open().",
                "Method",
                "open",
                Some("Open file store."),
                2,
            ),
            mk_sym(
                "src/mem_store.rs",
                "rust-analyzer cargo app 1.0 mem_store/MemoryStore#open().",
                "Method",
                "open",
                Some("Open memory store."),
                3,
            ),
        ];
        let poly_out = rank_and_interleave_candidates(poly, &[], &ts_spec, 6);
        assert_eq!(poly_out.len(), 3, "settleInvoice collapses to 1, open keeps both stores: {poly_out:?}");
        assert!(poly_out.iter().any(|c| c.file_path == "services/payments/ledger.ts"));
        assert!(!poly_out.iter().any(|c| c.file_path == "services/payments/client.ts"));
        assert_eq!(poly_out.iter().filter(|c| c.display_name == "open").count(), 2);

        // 4. Same-file and cross-file dedup preservation:
        //    - Short generic free `open()` must NOT collapse `FileStore#open()` / `MemoryStore#open()`.
        //    - Distinct cross-file `Method`s with long names (`StripeClient#process_payment_webhook`
        //      vs `PaypalClient#process_payment_webhook`) must stay separate.
        //    - Same-file `struct Config` + `fn config()` + `Module config`, AND same-file
        //      `FileStore#open` + `MemoryStore#open`, must preserve real code definitions and drop
        //      only the `Module` container.
        //    - Same-file `Module rate_limit` must never beat and delete `Limiter::rate_limit()`.
        //    - Explicit band (`ExplicitPath`) must drain completely ahead of unrelated `ActivePath` tabs.
        let adv_items = vec![
            mk_sym("src/fs.ts", "ts npm app 1.0 src/`fs.ts`/open().", "Function", "open", None, 0),
            mk_sym("src/stores.rs", "app stores/impl#[FileStore]open().", "Method", "open", None, 1),
            mk_sym("src/stores.rs", "app stores/impl#[MemoryStore]open().", "Method", "open", None, 2),
            mk_sym("src/config.rs", "app config/", "Module", "config", Some("Config module doc."), 3),
            mk_sym("src/config.rs", "app config/Config#", "Struct", "Config", None, 4),
            mk_sym("src/config.rs", "app config/config().", "Function", "config", None, 5),
            mk_sym(
                "services/stripe.rs",
                "app stripe/StripeClient#process_payment_webhook().",
                "Method",
                "process_payment_webhook",
                None,
                6,
            ),
            mk_sym(
                "services/paypal.rs",
                "app paypal/PaypalClient#process_payment_webhook().",
                "Method",
                "process_payment_webhook",
                None,
                7,
            ),
        ];
        let adv_spec = analyze_code_search_query("open config process_payment_webhook", &[]);
        let adv_out = rank_and_interleave_candidates(adv_items, &[], &adv_spec, 10);
        assert_eq!(
            adv_out.len(),
            7,
            "Module config must collapse while all 7 real code definitions stay separate: {adv_out:?}"
        );
        assert!(!adv_out.iter().any(|c| c.kind == "Module"));

        let rl_spec = analyze_code_search_query("how does rate_limit work", &[]);
        let rl_items = vec![
            mk_sym("src/rate_limit.rs", "app rate_limit/", "Module", "rate_limit", Some("Rate limit module."), 0),
            mk_sym(
                "src/rate_limit.rs",
                "app rate_limit/impl#[Limiter]rate_limit().",
                "Method",
                "rate_limit",
                Some("Enforce token bucket rate limiting."),
                1,
            ),
        ];
        let rl_out = rank_and_interleave_candidates(rl_items, &[], &rl_spec, 4);
        assert_eq!(rl_out.len(), 1);
        assert_eq!(rl_out[0].kind, "Method", "Method must beat same-file Module container");

        let exp_file_spec = analyze_code_search_query("check src/scip_query.rs", &[]);
        let mut band_items = vec![
            mk_sym("src/scip_query.rs", "app scip_query/fn1().", "Function", "fn1", None, 0),
            mk_sym("src/scip_query.rs", "app scip_query/fn2().", "Function", "fn2", None, 1),
            mk_sym("src/scip_query.rs", "app scip_query/fn3().", "Function", "fn3", None, 2),
            mk_sym("src/tab1.rs", "app tab1/t1().", "Function", "t1", None, 3),
            mk_sym("src/tab2.rs", "app tab2/t2().", "Function", "t2", None, 4),
        ];
        band_items[0].group = TargetGroup::ExplicitPath(0);
        band_items[1].group = TargetGroup::ExplicitPath(0);
        band_items[2].group = TargetGroup::ExplicitPath(0);
        band_items[3].group = TargetGroup::ActivePath(0);
        band_items[4].group = TargetGroup::ActivePath(1);
        let band_out = rank_and_interleave_candidates(band_items, &[], &exp_file_spec, 3);
        assert_eq!(
            band_out.iter().map(|c| c.display_name.as_str()).collect::<Vec<_>>(),
            vec!["fn1", "fn2", "fn3"],
            "explicit file query must keep 3/3 top-3 ahead of unrelated ActivePath tabs"
        );
    }

    #[test]
    fn same_file_dedup_preserves_distinct_owners_and_short_methods_while_demoting_containers() {
        let mk_sym = |fp: &str, sym: &str, kind: &str, disp: &str, doc: Option<&str>, ord: usize| {
            RankedCodeCandidate {
                file_path: fp.to_string(),
                symbol: sym.to_string(),
                kind: kind.to_string(),
                display_name: disp.to_string(),
                doc_summary: doc.map(ToOwned::to_owned),
                group: TargetGroup::PrimaryIdent(0),
                ord,
            }
        };

        // Same-file short free `fn open()` must NOT collapse same-file `FileStore#open()` / `MemoryStore#open()`.
        let open_spec = analyze_code_search_query("open", &[]);
        let same_file_open = vec![
            mk_sym("src/stores.rs", "app stores/open().", "Function", "open", Some("Free open."), 0),
            mk_sym("src/stores.rs", "app stores/impl#[FileStore]open().", "Method", "open", None, 1),
            mk_sym("src/stores.rs", "app stores/impl#[MemoryStore]open().", "Method", "open", None, 2),
        ];
        let open_out = rank_and_interleave_candidates(same_file_open, &[], &open_spec, 6);
        assert_eq!(open_out.len(), 3, "same-file short free fn and type methods stay distinct: {open_out:?}");

        // Same-file distinct-owner non-callables (`StatusA::Active` vs `StatusB::Active`) stay separate.
        let enum_spec = analyze_code_search_query("Active", &[]);
        let same_file_enums = vec![
            mk_sym("src/status.rs", "app status/StatusA#Active.", "EnumMember", "Active", None, 0),
            mk_sym("src/status.rs", "app status/StatusB#Active.", "EnumMember", "Active", None, 1),
        ];
        let enum_out = rank_and_interleave_candidates(same_file_enums, &[], &enum_spec, 6);
        assert_eq!(enum_out.len(), 2, "distinct-owner EnumMembers must not collapse: {enum_out:?}");

        // Polyglot `Namespace`/`Package` containers collapse in favor of real definitions even when qualified.
        let ns_spec = analyze_code_search_query("inspect auth::verify", &[]);
        let ns_items = vec![
            mk_sym("src/auth.ts", "ts app auth/verify/", "Namespace", "verify", Some("Verify namespace."), 0),
            mk_sym("src/auth.ts", "ts app other/verify().", "Function", "verify", Some("Verify function."), 1),
        ];
        let ns_out = rank_and_interleave_candidates(ns_items, &[], &ns_spec, 4);
        assert_eq!(ns_out.len(), 1);
        assert_eq!(ns_out[0].kind, "Function", "real Function must beat qualified Namespace container");
    }

    #[test]
    fn trait_impl_owners_and_cross_package_dedup_stay_distinct() {
        let mk_sym = |fp: &str, sym: &str, kind: &str, disp: &str, doc: Option<&str>, ord: usize| {
            RankedCodeCandidate {
                file_path: fp.to_string(),
                symbol: sym.to_string(),
                kind: kind.to_string(),
                display_name: disp.to_string(),
                doc_summary: doc.map(ToOwned::to_owned),
                group: TargetGroup::PrimaryIdent(0),
                ord,
            }
        };

        // Distinct trait impls on the same struct carry distinct owner prefixes and stay separate.
        let fmt_spec = analyze_code_search_query("fmt", &[]);
        let trait_impls = vec![
            mk_sym("src/model.rs", "app model/impl#[MyStruct][Display]fmt().", "Method", "fmt", None, 0),
            mk_sym("src/model.rs", "app model/impl#[MyStruct][Debug]fmt().", "Method", "fmt", None, 1),
        ];
        let trait_out = rank_and_interleave_candidates(trait_impls, &[], &fmt_spec, 6);
        assert_eq!(
            trait_out.len(),
            2,
            "Display::fmt and Debug::fmt on same struct must not collapse: {trait_out:?}"
        );

        // Cross-file dedup collapses same-package submodule+parent wrapper pairs, while keeping
        // distinct crates/services separate.
        let fn_spec = analyze_code_search_query("search_revoked_decisions", &[]);
        let same_pkg = vec![
            mk_sym(
                "crates/cortex-core/src/db/revoked.rs",
                "rust-analyzer cargo cortex-core 3.19.0 db/revoked/search_revoked_decisions().",
                "Function",
                "search_revoked_decisions",
                Some("Core helper."),
                0,
            ),
            mk_sym(
                "crates/cortex-core/src/db.rs",
                "rust-analyzer cargo cortex-core 3.19.0 db/impl#[SqlitePool]search_revoked_decisions().",
                "Method",
                "search_revoked_decisions",
                None,
                1,
            ),
        ];
        let same_pkg_out = rank_and_interleave_candidates(same_pkg, &[], &fn_spec, 6);
        assert_eq!(
            same_pkg_out.len(),
            1,
            "parent/submodule standalone+wrapper pair in same crate must collapse: {same_pkg_out:?}"
        );

        let cross_crate = vec![
            mk_sym(
                "crates/cortex-core/src/a.rs",
                "rust-analyzer cargo cortex-core 3.19.0 a/search_revoked_decisions().",
                "Function",
                "search_revoked_decisions",
                Some("Core implementation."),
                0,
            ),
            mk_sym(
                "crates/cortex-cli/src/b.rs",
                "rust-analyzer cargo cortex-cli 3.19.0 b/impl#[CliClient]search_revoked_decisions().",
                "Method",
                "search_revoked_decisions",
                Some("CLI client implementation."),
                1,
            ),
        ];
        let cross_crate_out = rank_and_interleave_candidates(cross_crate, &[], &fn_spec, 6);
        assert_eq!(
            cross_crate_out.len(),
            2,
            "distinct crate implementations must not collapse across crate boundaries: {cross_crate_out:?}"
        );
    }

    #[test]
    fn outgoing_rels_prevent_stdlib_starvation_and_prioritize_cross_file_calls() {
        let pool = crate::db::SqlitePool::open_code_in_memory(1).expect("pool");
        let conn = pool.acquire().expect("conn");

        let src_fp = "src/service.rs";
        let src_sym = "rust-analyzer cargo app 0.1.0 service/run().";
        crate::db::upsert_scip_symbol_for_namespace(
            &conn,
            "ns-rel-ord",
            crate::schema::Sensitivity::Public,
            &crate::schema::ScipSymbol {
                file_path: src_fp.to_string(),
                symbol: src_sym.to_string(),
                kind: "Function".to_string(),
                display_name: "run".to_string(),
                doc_summary: None,
            },
        )
        .expect("src sym");
        // Same-file helper (alphabetically earlier file path than z_store.rs)
        let same_file_helper = "rust-analyzer cargo app 0.1.0 service/aaa_helper().";
        let cross_file_callee = "rust-analyzer cargo app 0.1.0 z_store/commit().";
        for (fp, sym, name) in [
            (src_fp, same_file_helper, "aaa_helper"),
            ("src/z_store.rs", cross_file_callee, "commit"),
        ] {
            crate::db::upsert_scip_symbol_for_namespace(
                &conn,
                "ns-rel-ord",
                crate::schema::Sensitivity::Public,
                &crate::schema::ScipSymbol {
                    file_path: fp.to_string(),
                    symbol: sym.to_string(),
                    kind: "Function".to_string(),
                    display_name: name.to_string(),
                    doc_summary: None,
                },
            )
            .expect("dst sym");
        }
        for (dst_fp, dst_sym) in [
            (src_fp, same_file_helper),
            ("src/z_store.rs", cross_file_callee),
            (src_fp, "local 0"),
        ] {
            crate::db::upsert_scip_relationship_for_namespace(
                &conn,
                "ns-rel-ord",
                &crate::schema::ScipRelationship {
                    src_file_path: src_fp.to_string(),
                    src_symbol: src_sym.to_string(),
                    dst_file_path: dst_fp.to_string(),
                    dst_symbol: dst_sym.to_string(),
                    rel_kind: "CALLS".to_string(),
                },
            )
            .expect("ws rel");
        }
        // Flood 20 alphabetically-early alloc/core stdlib externals + 2 third-party crates.
        for i in 0..20 {
            crate::db::upsert_scip_relationship_for_namespace(
                &conn,
                "ns-rel-ord",
                &crate::schema::ScipRelationship {
                    src_file_path: src_fp.to_string(),
                    src_symbol: src_sym.to_string(),
                    dst_file_path: "<external>".to_string(),
                    dst_symbol: format!("rust-analyzer cargo alloc 1.80.0 vec/m_{i:02}()."),
                    rel_kind: "CALLS".to_string(),
                },
            )
            .expect("alloc rel");
        }
        for ext_sym in [
            "rust-analyzer cargo rusqlite 0.32.0 Connection#prepare().",
            "rust-analyzer cargo blake3 1.5.0 Hasher#update().",
        ] {
            crate::db::upsert_scip_relationship_for_namespace(
                &conn,
                "ns-rel-ord",
                &crate::schema::ScipRelationship {
                    src_file_path: src_fp.to_string(),
                    src_symbol: src_sym.to_string(),
                    dst_file_path: "<external>".to_string(),
                    dst_symbol: ext_sym.to_string(),
                    rel_kind: "CALLS".to_string(),
                },
            )
            .expect("third party rel");
        }

        let mut stmt = conn.prepare(SELECT_OUTGOING_RELS_SQL).expect("prepare");
        let rels = collect_outgoing_rels(&mut stmt, "ns-rel-ord", src_fp, src_sym, "cloud_llm")
            .expect("collect");

        assert!(
            rels.iter().all(|r| !r.contains("::local ")),
            "local targets must be excluded in SQL: {rels:?}"
        );
        assert!(
            rels[0].contains("src/z_store.rs"),
            "cross-file workspace CALLS must sort ahead of same-file helper: {rels:?}"
        );
        assert!(
            rels[1].contains("aaa_helper"),
            "same-file helper follows cross-file workspace CALLS: {rels:?}"
        );
        assert!(
            rels.iter().any(|r| r.contains("rusqlite"))
                && rels.iter().any(|r| r.contains("blake3")),
            "20 alloc externals must never starve third-party crates: {rels:?}"
        );
    }

    #[test]
    fn turkish_dotted_i_and_dotless_i_survive_fts_query_and_coherence() {
        let pool = crate::db::SqlitePool::open_code_in_memory(1).expect("pool");
        let conn = pool.acquire().expect("conn");
        crate::db::ensure_scip_symbols_fts(&conn).expect("fts");

        for (fp, sym, name) in [
            (
                "src/islem.rs",
                "rust-analyzer cargo app 0.1.0 islem/islem_handler().",
                "islem_handler",
            ),
            (
                "src/sinif.rs",
                "rust-analyzer cargo app 0.1.0 sinif/sinif_loader().",
                "sinif_loader",
            ),
        ] {
            crate::db::upsert_scip_symbol_for_namespace(
                &conn,
                "ns-tr-q",
                crate::schema::Sensitivity::Public,
                &crate::schema::ScipSymbol {
                    file_path: fp.to_string(),
                    symbol: sym.to_string(),
                    kind: "Function".to_string(),
                    display_name: name.to_string(),
                    doc_summary: None,
                },
            )
            .expect("seed");
        }

        // Turkish uppercase İ and pre-decomposed i\u{0307} must survive tokenization and FTS5.
        let spec_tr = analyze_code_search_query("İşlem handler", &[]);
        assert!(
            spec_tr.tokens.iter().any(|t| t == "işlem"),
            "expected clean işlem without U+0307: {:?}",
            spec_tr.tokens
        );
        let fts_tr = build_combined_fts5_query(&spec_tr.tokens, |_| true).expect("fts query");
        assert!(fts_tr.contains("\"işlem\""));

        let hits_tr = crate::db::search_code_symbols(&conn, "ns-tr-q", "cloud_llm", "İşlem handler", 4)
            .expect("search İşlem handler");
        assert!(
            hits_tr.iter().any(|h| h.display_name == "islem_handler"),
            "Turkish query must match ASCII symbol through FTS5 + coherence: {hits_tr:?}"
        );

        let hits_decomposed =
            crate::db::search_code_symbols(&conn, "ns-tr-q", "cloud_llm", "i\u{0307}şlem_handler", 4)
                .expect("search i+U+0307");
        assert!(
            hits_decomposed
                .iter()
                .any(|h| h.display_name == "islem_handler"),
            "non-precomposable i+U+0307 must stay intact: {hits_decomposed:?}"
        );

        // Turkish dotless ı (`sınıf`) emits ASCII `i` companion for FTS5 + coherence.
        let hits_dotless =
            crate::db::search_code_symbols(&conn, "ns-tr-q", "cloud_llm", "sınıf loader", 4)
                .expect("search sınıf loader");
        assert!(
            hits_dotless.iter().any(|h| h.display_name == "sinif_loader"),
            "dotless ı query must match ASCII sinif_loader: {hits_dotless:?}"
        );

        // Exact-case non-ASCII indexed file path (`src/İşlem.rs`) resolves cleanly.
        crate::db::upsert_scip_symbol_for_namespace(
            &conn,
            "ns-tr-q",
            crate::schema::Sensitivity::Public,
            &crate::schema::ScipSymbol {
                file_path: "src/İşlem.rs".to_string(),
                symbol: "rust-analyzer cargo app 0.1.0 islem_mod/run_turkish().".to_string(),
                kind: "Function".to_string(),
                display_name: "run_turkish".to_string(),
                doc_summary: None,
            },
        )
        .expect("seed non-ascii path");
        let hits_path = crate::db::search_code_symbols(&conn, "ns-tr-q", "cloud_llm", "src/İşlem.rs", 4)
            .expect("search src/İşlem.rs");
        assert!(
            hits_path.iter().any(|h| h.file_path == "src/İşlem.rs"),
            "exact-case non-ASCII file path must resolve: {hits_path:?}"
        );
    }

    #[test]
    fn scip_member_owner_prefix_respects_backticked_and_unclosed_brackets() {
        assert_eq!(
            scip_member_owner_prefix("mod/impl#[`Foo]`]bar()."),
            Some("mod/impl#[`Foo]`]")
        );
        assert_eq!(
            scip_member_owner_prefix("mod/impl#[MyType][Display]fmt()."),
            Some("mod/impl#[MyType][Display]")
        );
        assert_eq!(
            scip_member_owner_prefix("mod/impl#[Unclosed"),
            Some("mod/impl")
        );
    }
}
