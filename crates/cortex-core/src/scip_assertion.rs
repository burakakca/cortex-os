//! `Tier 2` `scip_path_assertion` Multi-Hop Cross-File Reachability Engine (`RISK-019-SCIP`,
//! `AC-05.2`, Mimari Plan §6.3).
//!
//! Evaluates frozen `scip_path_assertion` contracts (`entrypoints` -> `must_reach_any` /
//! `must_not_reach`, `follow_implementations`, `max_hops <= 5`) across `cortex_code.sqlite`
//! or binary/JSON `index.scip` artifacts (`--base-scip` vs `--head-scip`).

use crate::ast_synthesis::{
    MAX_POLICY_RULE_YAML_BYTES, detect_ast_language_from_path, read_policy_yaml_nofollow,
    resolve_policy_rules_dir_and_collect_yaml_nofollow,
};
use crate::critic::glob_matches_path;
use crate::scip_ingest::{
    MAX_SCIP_INDEX_BYTES, SCIP_EXTERNAL_FILE_SENTINEL, SCIP_ROLE_DEFINITION, ScipIngestError,
    ScipParsedIndex, decode_scip_index_protobuf, parse_scip_json_index,
};
use ast_grep_language::Language;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Hard ceiling (`5`) on multi-hop SCIP reachability traversal (`§6.3`).
pub const MAX_SCIP_ASSERTION_HOPS: usize = 5;

fn default_scip_assertion_type() -> String {
    "scip_path_assertion".to_string()
}

fn default_scip_severity() -> String {
    "block".to_string()
}

fn default_true() -> bool {
    true
}

fn default_max_hops() -> usize {
    MAX_SCIP_ASSERTION_HOPS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipEntrypointSelector {
    pub file_glob: String,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub symbol_glob: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipSymbolSelector {
    pub symbol_glob: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipPathAssertionRule {
    pub id: String,
    #[serde(rename = "type", default = "default_scip_assertion_type")]
    pub rule_type: String,
    #[serde(default = "default_scip_severity")]
    pub severity: String,
    #[serde(default)]
    pub message: Option<String>,
    pub entrypoints: Vec<ScipEntrypointSelector>,
    #[serde(default)]
    pub must_reach_any: Vec<ScipSymbolSelector>,
    #[serde(default)]
    pub must_not_reach: Vec<ScipSymbolSelector>,
    #[serde(default = "default_true")]
    pub follow_implementations: bool,
    #[serde(default = "default_max_hops")]
    pub max_hops: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScipAssertionViolationKind {
    MissingMustReachAny,
    ReachedForbiddenSink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipHopStep {
    pub hop: usize,
    pub file_path: String,
    pub symbol: String,
    pub display_name: String,
    pub line: usize,
    pub via_rel_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipAssertionViolation {
    pub rule_id: String,
    pub severity: String,
    pub kind: ScipAssertionViolationKind,
    pub entrypoint_file: String,
    pub entrypoint_symbol: String,
    /// 1-based line number for SARIF `2.1.0`.
    pub entrypoint_line: usize,
    pub message: String,
    pub witness_path: Vec<ScipHopStep>,
    pub is_new_in_head: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipAssertionReport {
    pub rules_evaluated: usize,
    pub entrypoints_checked: usize,
    pub head_violations: Vec<ScipAssertionViolation>,
    pub base_preexisting_count: usize,
}

/// Parse one or more `type: "scip_path_assertion"` rules from YAML text, cleanly ignoring
/// Tier-1 `ast-grep` rule documents.
pub fn load_scip_assertions_from_yaml_str(
    raw_yaml: &str,
    source_hint: &str,
) -> Result<Vec<ScipPathAssertionRule>, String> {
    if raw_yaml.len() > MAX_POLICY_RULE_YAML_BYTES {
        return Err(format!(
            "SCIP assertion YAML `{source_hint}` exceeds {} bytes limit",
            MAX_POLICY_RULE_YAML_BYTES
        ));
    }
    let mut rules = Vec::new();
    for doc_res in serde_yaml::Deserializer::from_str(raw_yaml) {
        let val: serde_yaml::Value = serde::Deserialize::deserialize(doc_res)
            .map_err(|e| format!("YAML syntax error in `{source_hint}`: {e}"))?;
        let Some(map) = val.as_mapping() else {
            continue;
        };
        let is_scip_assertion = map
            .get(serde_yaml::Value::String("type".to_string()))
            .and_then(|v| v.as_str())
            .is_some_and(|t| t.eq_ignore_ascii_case("scip_path_assertion"));
        if !is_scip_assertion {
            continue;
        }
        let parsed: ScipPathAssertionRule = serde_yaml::from_value(val)
            .map_err(|e| format!("invalid scip_path_assertion schema in `{source_hint}`: {e}"))?;
        if parsed.id.trim().is_empty() {
            return Err(format!("scip_path_assertion in `{source_hint}` has empty `id`"));
        }
        rules.push(parsed);
    }
    Ok(rules)
}

/// Load all `type: "scip_path_assertion"` YAML contracts from `rules_dir` (or `<rules_dir>/.cortex/rules`)
/// via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, failing closed on missing, non-directory, or symlinked
/// directories/files and recursively walking subdirectories up to depth 8.
pub fn load_scip_assertions_from_dir_nofollow(
    rules_dir: &Path,
) -> Result<Vec<ScipPathAssertionRule>, String> {
    let yaml_paths = resolve_policy_rules_dir_and_collect_yaml_nofollow(rules_dir)?;
    let mut out = Vec::new();
    for p in yaml_paths {
        let raw = read_policy_yaml_nofollow(&p)?;
        out.extend(load_scip_assertions_from_yaml_str(
            &raw,
            &p.display().to_string(),
        )?);
    }
    Ok(out)
}

// ============================================================================
// Stateless In-Memory SCIP Call & Implementation Graph
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipGraphNode {
    pub file_path: String,
    pub symbol: String,
    pub display_name: String,
    pub kind: String,
    /// 1-based line of definition (`1` when unknown).
    pub def_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipGraphEdge {
    pub dst_file_path: String,
    pub dst_symbol: String,
    pub rel_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipGraphOccurrence {
    pub symbol: String,
    /// 1-based start line.
    pub start_line: usize,
    /// 1-based end line.
    pub end_line: usize,
    pub role_flags: i32,
}

#[derive(Debug, Clone, Default)]
pub struct ScipCallGraph {
    pub nodes: BTreeMap<(String, String), ScipGraphNode>,
    pub outgoing: BTreeMap<(String, String), Vec<ScipGraphEdge>>,
    /// Maps `(interface_file, interface_symbol)` -> `[(impl_file, impl_symbol)]` for `follow_implementations`.
    pub implementors_of: BTreeMap<(String, String), Vec<(String, String)>>,
    pub symbol_defs: BTreeMap<String, Vec<(String, String)>>,
    pub occurrences_by_file: BTreeMap<String, Vec<ScipGraphOccurrence>>,
}

fn short_display_from_symbol(symbol: &str) -> String {
    let cleaned = symbol.trim_end_matches(|c: char| matches!(c, '.' | '#' | '(' | ')' | '/' | '!'));
    cleaned
        .rsplit(|c: char| matches!(c, '/' | '#' | ':' | ' '))
        .find(|s| !s.is_empty())
        .unwrap_or(symbol)
        .to_string()
}

impl ScipCallGraph {
    /// Load a [`ScipCallGraph`] from an open `cortex_code.sqlite` connection scoped to `namespace` (`#11`).
    pub fn from_code_db_for_namespace(
        conn: &Connection,
        namespace: &str,
    ) -> rusqlite::Result<Self> {
        let mut g = Self::default();

        {
            let mut sym_stmt = conn.prepare(
                "SELECT file_path, symbol, kind, display_name
                 FROM scip_symbols
                 WHERE namespace = ?1",
            )?;
            for row in sym_stmt.query_map(params![namespace], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })? {
                let (fp, sym, kind, disp) = row?;
                if kind != "Reference" && !sym.starts_with("local ") {
                    g.symbol_defs
                        .entry(sym.clone())
                        .or_default()
                        .push((fp.clone(), sym.clone()));
                }
                g.nodes.insert(
                    (fp.clone(), sym.clone()),
                    ScipGraphNode {
                        file_path: fp,
                        symbol: sym,
                        display_name: disp,
                        kind,
                        def_line: 1,
                    },
                );
            }
        }

        {
            let mut occ_stmt = conn.prepare(
                "SELECT file_path, symbol, start_line, end_line, role_flags
                 FROM scip_occurrences
                 WHERE namespace = ?1",
            )?;
            for row in occ_stmt.query_map(params![namespace], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })? {
                let (fp, sym, sl, el, rf) = row?;
                let start_1 = (sl.max(0) as usize) + 1;
                let end_1 = (el.max(sl).max(0) as usize) + 1;
                if (rf as i32 & SCIP_ROLE_DEFINITION) != 0 {
                    if let Some(n) = g.nodes.get_mut(&(fp.clone(), sym.clone())) {
                        n.def_line = start_1;
                    }
                }
                g.occurrences_by_file
                    .entry(fp)
                    .or_default()
                    .push(ScipGraphOccurrence {
                        symbol: sym,
                        start_line: start_1,
                        end_line: end_1,
                        role_flags: rf as i32,
                    });
            }
        }

        {
            let mut rel_stmt = conn.prepare(
                "SELECT src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
                 FROM scip_relationships
                 WHERE namespace = ?1",
            )?;
            for row in rel_stmt.query_map(params![namespace], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })? {
                let (sf, ss, df, ds, rk) = row?;
                g.insert_relationship(sf, ss, df, ds, rk);
            }
        }

        Ok(g)
    }

    /// Load a [`ScipCallGraph`] from an open `cortex_code.sqlite` connection.
    pub fn from_code_db(conn: &Connection) -> rusqlite::Result<Self> {
        Self::from_code_db_for_namespace(conn, "")
    }

    /// Build a [`ScipCallGraph`] directly in-memory from a [`ScipParsedIndex`] (`0` SQLite disk I/O).
    pub fn from_parsed_index(index: &ScipParsedIndex) -> Self {
        Self::from_parsed_indices(std::slice::from_ref(index))
    }

    /// Build a unified [`ScipCallGraph`] across multiple sharded [`ScipParsedIndex`] artifacts
    /// (2-pass merge so cross-shard symbol definitions resolve cleanly before relationship wiring).
    pub fn from_parsed_indices(indices: &[ScipParsedIndex]) -> Self {
        let mut g = Self::default();
        for index in indices {
            g.ingest_parsed_index_pass1(index);
        }
        for index in indices {
            g.ingest_parsed_index_pass2(index);
        }
        g
    }

    /// Incrementally merge a [`ScipParsedIndex`] shard into this [`ScipCallGraph`], upgrading any
    /// previously unresolved `<external>` targets whose definitions appear in `index`.
    pub fn merge_parsed_index(&mut self, index: &ScipParsedIndex) {
        self.ingest_parsed_index_pass1(index);
        self.ingest_parsed_index_pass2(index);
        self.resolve_external_edges();
    }

    fn ingest_parsed_index_pass1(&mut self, index: &ScipParsedIndex) {
        for doc in &index.documents {
            let fp = &doc.relative_path;
            for sym in &doc.symbols {
                let disp = if sym.display_name.trim().is_empty() {
                    short_display_from_symbol(&sym.symbol)
                } else {
                    sym.display_name.clone()
                };
                if !sym.symbol.starts_with("local ") {
                    let defs = self.symbol_defs.entry(sym.symbol.clone()).or_default();
                    if !defs.iter().any(|(f, _)| f == fp) {
                        defs.push((fp.clone(), sym.symbol.clone()));
                    }
                }
                self.nodes.insert(
                    (fp.clone(), sym.symbol.clone()),
                    ScipGraphNode {
                        file_path: fp.clone(),
                        symbol: sym.symbol.clone(),
                        display_name: disp,
                        kind: sym.kind.clone(),
                        def_line: 1,
                    },
                );
            }
            for occ in &doc.occurrences {
                if occ.symbol.is_empty() {
                    continue;
                }
                let (sl, el) = match occ.range.as_slice() {
                    [s, _, _] => ((*s).max(0) as usize + 1, (*s).max(0) as usize + 1),
                    [s, _, e, _, ..] => ((*s).max(0) as usize + 1, (*e).max(*s).max(0) as usize + 1),
                    _ => (1, 1),
                };
                if (occ.symbol_roles & SCIP_ROLE_DEFINITION) != 0 {
                    if !occ.symbol.starts_with("local ") {
                        let defs = self.symbol_defs.entry(occ.symbol.clone()).or_default();
                        if !defs.iter().any(|(f, _)| f == fp) {
                            defs.push((fp.clone(), occ.symbol.clone()));
                        }
                    }
                    let entry = self
                        .nodes
                        .entry((fp.clone(), occ.symbol.clone()))
                        .or_insert_with(|| ScipGraphNode {
                            file_path: fp.clone(),
                            symbol: occ.symbol.clone(),
                            display_name: short_display_from_symbol(&occ.symbol),
                            kind: "Definition".to_string(),
                            def_line: sl,
                        });
                    entry.def_line = sl;
                }
                self.occurrences_by_file
                    .entry(fp.clone())
                    .or_default()
                    .push(ScipGraphOccurrence {
                        symbol: occ.symbol.clone(),
                        start_line: sl,
                        end_line: el,
                        role_flags: occ.symbol_roles,
                    });
            }
        }
    }

    fn ingest_parsed_index_pass2(&mut self, index: &ScipParsedIndex) {
        // Wire relationships once `symbol_defs` is populated across all merged documents.
        for doc in &index.documents {
            let fp = &doc.relative_path;

            // Enclosing definition call synthesis
            let enc_defs: Vec<(&str, usize, usize)> = doc
                .occurrences
                .iter()
                .filter(|o| {
                    !o.symbol.is_empty()
                        && (o.symbol_roles & SCIP_ROLE_DEFINITION) != 0
                        && o.enclosing_range.len() >= 3
                })
                .map(|o| {
                    let (s, e) = match o.enclosing_range.as_slice() {
                        [sl, _, _] => ((*sl).max(0) as usize + 1, (*sl).max(0) as usize + 1),
                        [sl, _, el, _, ..] => {
                            ((*sl).max(0) as usize + 1, (*el).max(*sl).max(0) as usize + 1)
                        }
                        _ => (1, 1),
                    };
                    (o.symbol.as_str(), s, e)
                })
                .collect();

            for occ in &doc.occurrences {
                if occ.symbol.is_empty() || (occ.symbol_roles & SCIP_ROLE_DEFINITION) != 0 {
                    continue;
                }
                let sl = occ.range.first().copied().unwrap_or(0).max(0) as usize + 1;
                for &(enc_sym, es, ee) in &enc_defs {
                    if enc_sym != occ.symbol && sl >= es && sl <= ee {
                        let dst_fp = self.resolve_dst_file(fp, &occ.symbol, None);
                        self.insert_relationship(
                            fp.clone(),
                            enc_sym.to_string(),
                            dst_fp,
                            occ.symbol.clone(),
                            "CALLS".to_string(),
                        );
                    }
                }
            }

            for sym in &doc.symbols {
                for r in &sym.relationships {
                    let dst_fp = self.resolve_dst_file(fp, &r.dst_symbol, r.dst_file_path.as_deref());
                    let rk = if let Some(exp) = &r.rel_kind {
                        exp.to_ascii_uppercase()
                    } else if r.is_implementation {
                        "IMPLEMENTS".to_string()
                    } else if r.is_type_definition {
                        "TYPE_DEF".to_string()
                    } else if r.is_definition {
                        "EXPORTS".to_string()
                    } else {
                        "REFERENCES".to_string()
                    };
                    self.insert_relationship(
                        fp.clone(),
                        sym.symbol.clone(),
                        dst_fp,
                        r.dst_symbol.clone(),
                        rk,
                    );
                }
            }

            for er in &doc.relationships {
                let dst_fp = self.resolve_dst_file(fp, &er.dst_symbol, er.dst_file_path.as_deref());
                self.insert_relationship(
                    fp.clone(),
                    er.src_symbol.clone(),
                    dst_fp,
                    er.dst_symbol.clone(),
                    er.rel_kind.to_ascii_uppercase(),
                );
            }
        }
    }

    fn resolve_external_edges(&mut self) {
        let mut new_impl_links: Vec<((String, String), (String, String))> = Vec::new();
        for ((src_fp, src_sym), edges) in &mut self.outgoing {
            for edge in edges.iter_mut() {
                if edge.dst_file_path == SCIP_EXTERNAL_FILE_SENTINEL {
                    if let Some(resolved_fp) = self
                        .symbol_defs
                        .get(&edge.dst_symbol)
                        .and_then(|v| v.first())
                        .map(|(f, _)| f.clone())
                    {
                        edge.dst_file_path = resolved_fp.clone();
                        if edge.rel_kind == "IMPLEMENTS" {
                            new_impl_links.push((
                                (resolved_fp, edge.dst_symbol.clone()),
                                (src_fp.clone(), src_sym.clone()),
                            ));
                        }
                    }
                }
            }
        }
        for (iface, imp) in new_impl_links {
            let entry = self.implementors_of.entry(iface).or_default();
            if !entry.contains(&imp) {
                entry.push(imp);
            }
        }
    }

    /// Load a binary `.scip` or `.json` SCIP artifact from disk (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`)
    /// directly into an in-memory [`ScipCallGraph`], enforcing `MAX_SCIP_INDEX_BYTES` (`#17`).
    pub fn from_scip_file_nofollow(path: &Path) -> Result<Self, ScipIngestError> {
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut file = opts.open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(ScipIngestError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("refusing non-regular SCIP file: {}", path.display()),
            )));
        }
        if meta.len() > MAX_SCIP_INDEX_BYTES as u64 {
            return Err(ScipIngestError::WireFormat(format!(
                "SCIP file exceeds {} bytes limit",
                MAX_SCIP_INDEX_BYTES
            )));
        }
        let initial_cap = (meta.len() as usize).min(1024 * 1024);
        let mut buf = Vec::with_capacity(initial_cap);
        (&mut file)
            .take((MAX_SCIP_INDEX_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_SCIP_INDEX_BYTES {
            return Err(ScipIngestError::WireFormat(format!(
                "SCIP file read exceeded {} bytes limit",
                MAX_SCIP_INDEX_BYTES
            )));
        }
        let is_json = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            || buf
                .iter()
                .copied()
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|b| b == b'{');
        let parsed = if is_json {
            let s = std::str::from_utf8(&buf)
                .map_err(|_| ScipIngestError::JsonFormat("non-UTF8 JSON SCIP file".to_string()))?;
            parse_scip_json_index(s)?
        } else {
            decode_scip_index_protobuf(&buf)?
        };
        Ok(Self::from_parsed_index(&parsed))
    }

    fn resolve_dst_file(&self, src_fp: &str, dst_sym: &str, explicit_opt: Option<&str>) -> String {
        if let Some(exp) = explicit_opt {
            return exp.to_string();
        }
        if dst_sym.starts_with("local ") {
            return src_fp.to_string();
        }
        self.symbol_defs
            .get(dst_sym)
            .and_then(|v| v.first())
            .map(|(f, _)| f.clone())
            .unwrap_or_else(|| SCIP_EXTERNAL_FILE_SENTINEL.to_string())
    }

    fn insert_relationship(
        &mut self,
        src_fp: String,
        src_sym: String,
        dst_fp: String,
        dst_sym: String,
        rel_kind: String,
    ) {
        self.nodes
            .entry((src_fp.clone(), src_sym.clone()))
            .or_insert_with(|| ScipGraphNode {
                file_path: src_fp.clone(),
                symbol: src_sym.clone(),
                display_name: short_display_from_symbol(&src_sym),
                kind: "Symbol".to_string(),
                def_line: 1,
            });
        self.nodes
            .entry((dst_fp.clone(), dst_sym.clone()))
            .or_insert_with(|| ScipGraphNode {
                file_path: dst_fp.clone(),
                symbol: dst_sym.clone(),
                display_name: short_display_from_symbol(&dst_sym),
                kind: "Symbol".to_string(),
                def_line: 1,
            });

        if rel_kind == "IMPLEMENTS" {
            self.implementors_of
                .entry((dst_fp.clone(), dst_sym.clone()))
                .or_default()
                .push((src_fp.clone(), src_sym.clone()));
        }

        self.outgoing
            .entry((src_fp, src_sym))
            .or_default()
            .push(ScipGraphEdge {
                dst_file_path: dst_fp,
                dst_symbol: dst_sym,
                rel_kind,
            });
    }
}

// ============================================================================
// Wildcard Symbol Matcher & Bounded Multi-Hop Reachability Evaluator
// ============================================================================

fn wildcard_match_chars(pattern_str: &str, text_str: &str) -> bool {
    let pattern: Vec<char> = pattern_str.chars().collect();
    let text: Vec<char> = text_str.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

/// Match a SCIP symbol node against a frozen `symbol_glob` such as `"*::requireAuth(*)"` or
/// `"*::rawSqlQuery(*)"`, supporting both canonical `mod::fn(...)` symbols and `scip-typescript` /
/// `rust-analyzer` descriptor strings (`".../requireAuth()."`).
pub fn scip_symbol_matches_glob(glob: &str, file_path: &str, symbol: &str, display_name: &str) -> bool {
    let pat = glob.trim();
    if pat.is_empty() {
        return false;
    }
    if wildcard_match_chars(pat, symbol) {
        return true;
    }

    let disp = if display_name.trim().is_empty() {
        short_display_from_symbol(symbol)
    } else {
        display_name.trim().to_string()
    };

    let cand_1 = format!("{file_path}::{disp}()");
    if wildcard_match_chars(pat, &cand_1) {
        return true;
    }

    let norm_sym = symbol
        .trim_end_matches('.')
        .replace(['/', '#'], "::");
    let norm_with_parens = if norm_sym.contains('(') {
        norm_sym
    } else {
        format!("{norm_sym}()")
    };
    wildcard_match_chars(pat, &norm_with_parens)
}

#[derive(Debug, Clone)]
struct DiscoveredEntrypoint {
    file_path: String,
    label: String,
    line: usize,
    seed_nodes: Vec<(String, String)>,
}

fn discover_entrypoints_for_rule(
    rule: &ScipPathAssertionRule,
    graph: &ScipCallGraph,
    sources_opt: Option<&BTreeMap<String, String>>,
    affected_files_opt: Option<&BTreeSet<String>>,
) -> Vec<DiscoveredEntrypoint> {
    let mut entrypoints = Vec::new();

    // Collect distinct files present in graph or sources matching each selector's `file_glob`.
    let mut candidate_files: BTreeSet<String> = graph
        .nodes
        .keys()
        .filter(|(fp, _)| fp != SCIP_EXTERNAL_FILE_SENTINEL)
        .filter(|(fp, _)| affected_files_opt.is_none_or(|aff| aff.contains(fp)))
        .map(|(fp, _)| fp.clone())
        .collect();
    if let Some(srcs) = sources_opt {
        for k in srcs.keys() {
            if affected_files_opt.is_none_or(|aff| aff.contains(k)) {
                candidate_files.insert(k.clone());
            }
        }
    }

    for sel in &rule.entrypoints {
        for file_path in &candidate_files {
            if !glob_matches_path(&sel.file_glob, file_path) {
                continue;
            }

            // Mode A: Source text + `ast-grep` `pattern` available -> bind per route AST statement!
            if let (Some(pattern_str), Some(src)) = (
                sel.pattern.as_deref().filter(|s| !s.trim().is_empty()),
                sources_opt.and_then(|m| m.get(file_path)),
            ) {
                if let Some(lang) = detect_ast_language_from_path(file_path) {
                    let grep = lang.ast_grep(src);
                    let occs = graph.occurrences_by_file.get(file_path);
                    for m in grep.root().find_all(pattern_str) {
                        let start_line = m.start_pos().line() + 1;
                        let end_line = (m.end_pos().line() + 1).max(start_line);
                        let matched_text = m.text().into_owned();
                        let mut seeds = Vec::new();

                        if let Some(file_occs) = occs {
                            for occ in file_occs {
                                if occ.start_line <= end_line && occ.end_line >= start_line {
                                    let resolved_fp =
                                        graph.resolve_dst_file(file_path, &occ.symbol, None);
                                    if graph.nodes.contains_key(&(file_path.clone(), occ.symbol.clone())) {
                                        seeds.push((file_path.clone(), occ.symbol.clone()));
                                    }
                                    if resolved_fp != *file_path {
                                        seeds.push((resolved_fp, occ.symbol.clone()));
                                    }
                                }
                            }
                        }

                        // Fallback identifier binding when SCIP index only populated `symbols` + `relationships`
                        if seeds.is_empty() {
                            for ((n_fp, n_sym), node) in &graph.nodes {
                                if !node.display_name.is_empty()
                                    && matched_text.contains(&node.display_name)
                                {
                                    seeds.push((n_fp.clone(), n_sym.clone()));
                                }
                            }
                        }

                        seeds.sort();
                        seeds.dedup();
                        if !seeds.is_empty() {
                            entrypoints.push(DiscoveredEntrypoint {
                                file_path: file_path.clone(),
                                label: matched_text
                                    .lines()
                                    .next()
                                    .unwrap_or("route_entrypoint")
                                    .trim()
                                    .to_string(),
                                line: start_line,
                                seed_nodes: seeds,
                            });
                        }
                    }
                    continue;
                }
            }

            // Mode B: Pure SCIP graph mode (`--head-scip` without source blobs or `pattern` omitted)
            for ((n_fp, n_sym), node) in &graph.nodes {
                if n_fp != file_path
                    || n_sym.starts_with("local ")
                    || node.kind == "Reference"
                {
                    continue;
                }
                if let Some(ref sym_glob) = sel.symbol_glob {
                    if !scip_symbol_matches_glob(sym_glob, n_fp, n_sym, &node.display_name) {
                        continue;
                    }
                }
                // Skip pure guard helper definitions themselves if they match `must_reach_any`
                let is_guard_itself = rule.must_reach_any.iter().any(|mr| {
                    scip_symbol_matches_glob(&mr.symbol_glob, n_fp, n_sym, &node.display_name)
                });
                if is_guard_itself {
                    continue;
                }
                // Evaluate symbols that actually have outgoing relationships in the route file
                if graph.outgoing.contains_key(&(n_fp.clone(), n_sym.clone())) {
                    entrypoints.push(DiscoveredEntrypoint {
                        file_path: n_fp.clone(),
                        label: node.display_name.clone(),
                        line: node.def_line,
                        seed_nodes: vec![(n_fp.clone(), n_sym.clone())],
                    });
                }
            }
        }
    }

    entrypoints
}

fn evaluate_single_entrypoint(
    rule: &ScipPathAssertionRule,
    ep: &DiscoveredEntrypoint,
    graph: &ScipCallGraph,
) -> Vec<ScipAssertionViolation> {
    let max_hops = rule.max_hops.clamp(1, MAX_SCIP_ASSERTION_HOPS);

    let mut queue: VecDeque<((String, String), usize)> = VecDeque::new();
    let mut visited: BTreeMap<(String, String), usize> = BTreeMap::new();
    // Parent map: `child -> (parent, rel_kind)`
    let mut parent_map: BTreeMap<(String, String), (Option<(String, String)>, String)> =
        BTreeMap::new();

    for seed in &ep.seed_nodes {
        if !visited.contains_key(seed) {
            visited.insert(seed.clone(), 0);
            parent_map.insert(seed.clone(), (None, "ENTRYPOINT".to_string()));
            queue.push_back((seed.clone(), 0));
        }
    }

    let mut reached_must_reach = rule.must_reach_any.is_empty();
    let mut forbidden_hit: Option<((String, String), String)> = None;

    while let Some((cur_key, hop)) = queue.pop_front() {
        let (cur_fp, cur_sym) = &cur_key;
        let disp = graph
            .nodes
            .get(&cur_key)
            .map(|n| n.display_name.as_str())
            .unwrap_or("");

        if !reached_must_reach
            && rule
                .must_reach_any
                .iter()
                .any(|mr| scip_symbol_matches_glob(&mr.symbol_glob, cur_fp, cur_sym, disp))
        {
            reached_must_reach = true;
        }

        if forbidden_hit.is_none() {
            if let Some(mn) = rule
                .must_not_reach
                .iter()
                .find(|mn| scip_symbol_matches_glob(&mn.symbol_glob, cur_fp, cur_sym, disp))
            {
                forbidden_hit = Some((cur_key.clone(), mn.symbol_glob.clone()));
            }
        }

        if hop >= max_hops {
            continue;
        }

        // 1. Direct outgoing SCIP relationships
        if let Some(edges) = graph.outgoing.get(&cur_key) {
            for edge in edges {
                let mut next_targets = vec![(edge.dst_file_path.clone(), edge.dst_symbol.clone())];
                // Also resolve `<external>` against `symbol_defs` if defined in another indexed file
                if edge.dst_file_path == SCIP_EXTERNAL_FILE_SENTINEL {
                    if let Some(defs) = graph.symbol_defs.get(&edge.dst_symbol) {
                        next_targets.extend(defs.iter().cloned());
                    }
                }
                for next_key in next_targets {
                    if !visited.contains_key(&next_key) {
                        visited.insert(next_key.clone(), hop + 1);
                        parent_map.insert(
                            next_key.clone(),
                            (Some(cur_key.clone()), edge.rel_kind.clone()),
                        );
                        queue.push_back((next_key, hop + 1));
                    }
                }
            }
        }

        // 2. Dynamic dispatch expansion when `follow_implementations == true`
        if rule.follow_implementations {
            let mut impl_targets: Vec<(String, String)> = Vec::new();
            if let Some(impls) = graph.implementors_of.get(&cur_key) {
                impl_targets.extend(impls.iter().cloned());
            }
            if let Some(ext_impls) = graph
                .implementors_of
                .get(&(SCIP_EXTERNAL_FILE_SENTINEL.to_string(), cur_sym.clone()))
            {
                impl_targets.extend(ext_impls.iter().cloned());
            }
            for impl_key in impl_targets {
                if !visited.contains_key(&impl_key) {
                    visited.insert(impl_key.clone(), hop + 1);
                    parent_map.insert(
                        impl_key.clone(),
                        (Some(cur_key.clone()), "IMPLEMENTS_DISPATCH".to_string()),
                    );
                    queue.push_back((impl_key, hop + 1));
                }
            }
        }
    }

    let reconstruct_path = |target: &(String, String)| -> Vec<ScipHopStep> {
        let mut chain = Vec::new();
        let mut cursor = Some(target.clone());
        while let Some(k) = cursor {
            let hop = visited.get(&k).copied().unwrap_or(0);
            let (parent_opt, rel) = parent_map
                .get(&k)
                .cloned()
                .unwrap_or((None, "CALLS".to_string()));
            let (disp, line) = graph
                .nodes
                .get(&k)
                .map(|n| (n.display_name.clone(), n.def_line))
                .unwrap_or_else(|| (short_display_from_symbol(&k.1), 1));
            chain.push(ScipHopStep {
                hop,
                file_path: k.0.clone(),
                symbol: k.1.clone(),
                display_name: disp,
                line,
                via_rel_kind: rel,
            });
            cursor = parent_opt;
        }
        chain.reverse();
        chain
    };

    let mut out = Vec::new();

    if !reached_must_reach {
        let required_list: Vec<&str> = rule
            .must_reach_any
            .iter()
            .map(|s| s.symbol_glob.as_str())
            .collect();
        let seed_step = ep.seed_nodes.first().map(|s| reconstruct_path(s)).unwrap_or_default();
        out.push(ScipAssertionViolation {
            rule_id: rule.id.clone(),
            severity: rule.severity.clone(),
            kind: ScipAssertionViolationKind::MissingMustReachAny,
            entrypoint_file: ep.file_path.clone(),
            entrypoint_symbol: ep.label.clone(),
            entrypoint_line: ep.line,
            message: format!(
                "[{}] Entrypoint `{}` in `{}`:{}` does not reach any mandatory guard [{}] within {} SCIP hops",
                rule.id,
                ep.label,
                ep.file_path,
                ep.line,
                required_list.join(", "),
                max_hops
            ),
            witness_path: seed_step,
            is_new_in_head: true,
        });
    }

    if let Some((sink_key, matched_glob)) = forbidden_hit {
        let witness = reconstruct_path(&sink_key);
        let hops = witness.last().map(|s| s.hop).unwrap_or(1);
        out.push(ScipAssertionViolation {
            rule_id: rule.id.clone(),
            severity: rule.severity.clone(),
            kind: ScipAssertionViolationKind::ReachedForbiddenSink,
            entrypoint_file: ep.file_path.clone(),
            entrypoint_symbol: ep.label.clone(),
            entrypoint_line: ep.line,
            message: format!(
                "[{}] Entrypoint `{}` in `{}:{}` reaches forbidden sink `{}` (`{}`) in {} SCIP hop(s)",
                rule.id, ep.label, ep.file_path, ep.line, sink_key.1, matched_glob, hops
            ),
            witness_path: witness,
            is_new_in_head: true,
        });
    }

    out
}

fn compute_graph_reverse_diff_cone(
    graph: &ScipCallGraph,
    changed_files: &BTreeSet<String>,
    max_hops: usize,
) -> BTreeSet<(String, String)> {
    if changed_files.is_empty() {
        return BTreeSet::new();
    }

    let mut reverse_edges: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    for (src_key, edges) in &graph.outgoing {
        for edge in edges {
            let dst_key = (edge.dst_file_path.clone(), edge.dst_symbol.clone());
            reverse_edges
                .entry(dst_key)
                .or_default()
                .push(src_key.clone());
            if edge.dst_file_path == SCIP_EXTERNAL_FILE_SENTINEL {
                if let Some(defs) = graph.symbol_defs.get(&edge.dst_symbol) {
                    for def_key in defs {
                        reverse_edges
                            .entry(def_key.clone())
                            .or_default()
                            .push(src_key.clone());
                    }
                }
            }
        }
    }

    let mut impl_reverse: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    for (iface_key, impls) in &graph.implementors_of {
        for imp_key in impls {
            impl_reverse
                .entry(imp_key.clone())
                .or_default()
                .push(iface_key.clone());
        }
    }

    let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
    let mut queue: VecDeque<((String, String), usize)> = VecDeque::new();
    for key in graph.nodes.keys() {
        if changed_files.contains(&key.0) && visited.insert(key.clone()) {
            queue.push_back((key.clone(), 0));
        }
    }

    while let Some((cur_key, hop)) = queue.pop_front() {
        if hop >= max_hops {
            continue;
        }
        if let Some(callers) = reverse_edges.get(&cur_key) {
            for caller in callers {
                if visited.insert(caller.clone()) {
                    queue.push_back((caller.clone(), hop + 1));
                }
            }
        }
        if cur_key.0 != SCIP_EXTERNAL_FILE_SENTINEL {
            let ext_key = (SCIP_EXTERNAL_FILE_SENTINEL.to_string(), cur_key.1.clone());
            if let Some(ext_callers) = reverse_edges.get(&ext_key) {
                for caller in ext_callers {
                    if visited.insert(caller.clone()) {
                        queue.push_back((caller.clone(), hop + 1));
                    }
                }
            }
        }
        if let Some(interfaces) = impl_reverse.get(&cur_key) {
            for iface in interfaces {
                if visited.insert(iface.clone()) {
                    queue.push_back((iface.clone(), hop + 1));
                }
            }
        }
    }

    visited
}

fn collect_affected_files_for_cone(
    graph: &ScipCallGraph,
    changed_files: &BTreeSet<String>,
    cone: &BTreeSet<(String, String)>,
) -> BTreeSet<String> {
    let mut files: BTreeSet<String> = changed_files.clone();
    let mut cone_symbols: BTreeSet<&str> = BTreeSet::new();
    for (fp, sym) in cone {
        files.insert(fp.clone());
        cone_symbols.insert(sym.as_str());
    }
    for (fp, occs) in &graph.occurrences_by_file {
        if !files.contains(fp) && occs.iter().any(|o| cone_symbols.contains(o.symbol.as_str())) {
            files.insert(fp.clone());
        }
    }
    files
}

/// Evaluate `rules` (`RISK-019-SCIP` `scip_path_assertion`) against a single [`ScipCallGraph`].
pub fn evaluate_scip_assertions_single_graph(
    rules: &[ScipPathAssertionRule],
    graph: &ScipCallGraph,
    sources: &BTreeMap<String, String>,
) -> Vec<ScipAssertionViolation> {
    let sources_opt = (!sources.is_empty()).then_some(sources);
    let mut violations = Vec::new();
    for rule in rules {
        for ep in discover_entrypoints_for_rule(rule, graph, sources_opt, None) {
            violations.extend(evaluate_single_entrypoint(rule, &ep, graph));
        }
    }
    violations
}

/// Evaluate `rules` (`RISK-019-SCIP` `scip_path_assertion`) across `head_graph` and optional
/// `base_graph`, optionally pruning evaluated entrypoints to the reverse diff-cone of
/// `changed_files_opt` (within `max_hops`) to scale to large monorepos without missing
/// caller regressions.
pub fn evaluate_scip_assertions_diff_with_changed_files(
    rules: &[ScipPathAssertionRule],
    base_graph_opt: Option<&ScipCallGraph>,
    head_graph: &ScipCallGraph,
    base_sources: &BTreeMap<String, String>,
    head_sources: &BTreeMap<String, String>,
    changed_files_opt: Option<&BTreeSet<String>>,
) -> ScipAssertionReport {
    let base_sources_opt = (!base_sources.is_empty()).then_some(base_sources);
    let head_sources_opt = (!head_sources.is_empty()).then_some(head_sources);

    let active_changed = changed_files_opt.filter(|cf| !cf.is_empty());
    let max_rule_hops = rules
        .iter()
        .map(|r| r.max_hops.clamp(1, MAX_SCIP_ASSERTION_HOPS))
        .max()
        .unwrap_or(MAX_SCIP_ASSERTION_HOPS);

    let (cone_opt, head_files_opt, base_files_opt) = if let Some(cf) = active_changed {
        let mut combined_cone = compute_graph_reverse_diff_cone(head_graph, cf, max_rule_hops);
        if let Some(bg) = base_graph_opt {
            combined_cone.extend(compute_graph_reverse_diff_cone(bg, cf, max_rule_hops));
        }
        let head_files = collect_affected_files_for_cone(head_graph, cf, &combined_cone);
        let base_files = base_graph_opt
            .map(|bg| collect_affected_files_for_cone(bg, cf, &combined_cone));
        (Some(combined_cone), Some(head_files), base_files)
    } else {
        (None, None, None)
    };

    let entrypoint_in_cone = |ep: &DiscoveredEntrypoint| -> bool {
        let (Some(cf), Some(cone)) = (active_changed, cone_opt.as_ref()) else {
            return true;
        };
        cf.contains(&ep.file_path) || ep.seed_nodes.iter().any(|s| cone.contains(s))
    };

    let mut base_signatures: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    if let Some(bg) = base_graph_opt {
        for rule in rules {
            for ep in discover_entrypoints_for_rule(
                rule,
                bg,
                base_sources_opt,
                base_files_opt.as_ref(),
            ) {
                if !entrypoint_in_cone(&ep) {
                    continue;
                }
                for v in evaluate_single_entrypoint(rule, &ep, bg) {
                    let kind_tag = match v.kind {
                        ScipAssertionViolationKind::MissingMustReachAny => "MISSING_GUARD",
                        ScipAssertionViolationKind::ReachedForbiddenSink => "FORBIDDEN_SINK",
                    };
                    base_signatures.insert((
                        v.rule_id,
                        v.entrypoint_file,
                        v.entrypoint_symbol,
                        kind_tag.to_string(),
                    ));
                }
            }
        }
    }

    let mut entrypoints_checked = 0usize;
    let mut head_violations = Vec::new();
    let mut base_preexisting_count = 0usize;

    for rule in rules {
        let eps: Vec<DiscoveredEntrypoint> = discover_entrypoints_for_rule(
            rule,
            head_graph,
            head_sources_opt,
            head_files_opt.as_ref(),
        )
        .into_iter()
        .filter(|ep| entrypoint_in_cone(ep))
        .collect();
        entrypoints_checked += eps.len();
        for ep in eps {
            for mut v in evaluate_single_entrypoint(rule, &ep, head_graph) {
                let kind_tag = match v.kind {
                    ScipAssertionViolationKind::MissingMustReachAny => "MISSING_GUARD",
                    ScipAssertionViolationKind::ReachedForbiddenSink => "FORBIDDEN_SINK",
                };
                let sig = (
                    v.rule_id.clone(),
                    v.entrypoint_file.clone(),
                    v.entrypoint_symbol.clone(),
                    kind_tag.to_string(),
                );
                if base_signatures.contains(&sig) {
                    v.is_new_in_head = false;
                    base_preexisting_count += 1;
                }
                head_violations.push(v);
            }
        }
    }

    ScipAssertionReport {
        rules_evaluated: rules.len(),
        entrypoints_checked,
        head_violations,
        base_preexisting_count,
    }
}

/// Evaluate `rules` (`RISK-019-SCIP` `scip_path_assertion`) across `head_graph` and optional
/// `base_graph`, tagging whether each `HEAD` violation is newly introduced relative to `BASE`.
pub fn evaluate_scip_assertions_diff(
    rules: &[ScipPathAssertionRule],
    base_graph_opt: Option<&ScipCallGraph>,
    head_graph: &ScipCallGraph,
    base_sources_opt: Option<&BTreeMap<String, String>>,
    head_sources_opt: Option<&BTreeMap<String, String>>,
) -> ScipAssertionReport {
    let empty = BTreeMap::new();
    evaluate_scip_assertions_diff_with_changed_files(
        rules,
        base_graph_opt,
        head_graph,
        base_sources_opt.unwrap_or(&empty),
        head_sources_opt.unwrap_or(&empty),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::os::unix::fs::symlink;

    #[test]
    fn from_scip_file_nofollow_rejects_oversized_file_before_allocating() {
        let dir = std::env::temp_dir().join(format!("cx_scip_bounds_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let huge_scip = dir.join("huge.scip");
        {
            let f = File::create(&huge_scip).expect("create sparse scip");
            f.set_len((MAX_SCIP_INDEX_BYTES + 4096) as u64)
                .expect("set_len sparse");
        }
        let err = ScipCallGraph::from_scip_file_nofollow(&huge_scip)
            .expect_err("oversized scip file must be rejected");
        assert!(matches!(err, ScipIngestError::WireFormat(_)));
        assert!(err.to_string().contains("exceeds"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scip_policy_dir_fails_closed_on_missing_symlinks_nondir_and_walks_subdirs_recursively() {
        let tmp = std::env::temp_dir().join(format!("cx_scip_pdir_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("nested/security")).unwrap();

        let scip_yaml = "id: SCIP-NESTED-1\ntype: scip_path_assertion\nentrypoints:\n  - file_glob: \"src/**\"\nmust_reach_any:\n  - symbol_glob: \"*::requireAuth*\"\n";

        // 1. Missing directory fails closed (`Err`), never silently returns empty Vec.
        let missing_err = load_scip_assertions_from_dir_nofollow(&tmp.join("does-not-exist"))
            .expect_err("missing dir must fail closed");
        assert!(!missing_err.contains("POLICY_TAMPER_DETECTED"));

        // 2. Non-directory file fails closed (`Err`).
        let not_dir = tmp.join("plain.yml");
        fs::write(&not_dir, scip_yaml).unwrap();
        let nondir_err = load_scip_assertions_from_dir_nofollow(&not_dir)
            .expect_err("non-directory must fail closed");
        assert!(!nondir_err.contains("POLICY_TAMPER_DETECTED"));

        // 3. Intermediate `.cortex` symlink fails closed with POLICY_TAMPER_DETECTED (no fallback).
        let base_sym_cortex = tmp.join("base_sym_cortex");
        fs::create_dir_all(&base_sym_cortex).unwrap();
        symlink(tmp.join("nested"), base_sym_cortex.join(".cortex")).unwrap();
        let sym_cortex_err = load_scip_assertions_from_dir_nofollow(&base_sym_cortex).unwrap_err();
        assert!(
            sym_cortex_err.contains("POLICY_TAMPER_DETECTED"),
            "got: {sym_cortex_err}"
        );

        // 4. Non-directory `.cortex/rules` file fails closed (no fallback to `rules_dir`).
        let base_nondir_rules = tmp.join("base_nondir_rules");
        fs::create_dir_all(base_nondir_rules.join(".cortex")).unwrap();
        fs::write(base_nondir_rules.join(".cortex/rules"), "not a dir").unwrap();
        assert!(load_scip_assertions_from_dir_nofollow(&base_nondir_rules).is_err());

        // 5. Recursive subdirectory `.yml` SCIP assertions are discovered deterministically.
        fs::write(tmp.join("nested/security/auth-path.yml"), scip_yaml).unwrap();
        let loaded =
            load_scip_assertions_from_dir_nofollow(&tmp.join("nested")).expect("load nested scip");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "SCIP-NESTED-1");

        // 6. Symlink inside subdirectory fails closed with POLICY_TAMPER_DETECTED.
        let sym_sub = tmp.join("nested/security/evil-link.yml");
        symlink(tmp.join("nested/security/auth-path.yml"), &sym_sub).unwrap();
        let sym_err = load_scip_assertions_from_dir_nofollow(&tmp.join("nested")).unwrap_err();
        assert!(sym_err.contains("POLICY_TAMPER_DETECTED"), "got: {sym_err}");
        fs::remove_file(&sym_sub).unwrap();

        // 7. Recursion depth > 8 fails closed.
        let mut deep = tmp.join("nested");
        for i in 0..=9 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        let deep_err = load_scip_assertions_from_dir_nofollow(&tmp.join("nested")).unwrap_err();
        assert!(deep_err.contains("depth"), "got: {deep_err}");

        let _ = fs::remove_dir_all(&tmp);
    }
}
