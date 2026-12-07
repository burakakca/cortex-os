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
    ScipParsedIndex, classify_scip_occurrence_rel_kind, decode_scip_index_protobuf,
    normalize_occ_range, parse_scip_json_index, proto_rel_to_classified_kinds, range_contains_span,
};
use ast_grep_core::{Doc, Node};
use ast_grep_language::Language;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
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
    /// Optional explicit list of SCIP relationship kinds (`CALLS`, `REFERENCES`, `TYPE_REF`,
    /// `IMPLEMENTS`, `TYPE_DEF`, `EXPORTS`) to traverse during BFS. Defaults to `CALLS`-only
    /// when empty (`H17`).
    #[serde(default)]
    pub edge_kinds: Vec<String>,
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

/// Parse one or more `type: "scip_path_assertion"` rules from YAML text (supporting multi-doc
/// `---` and `rules: [...]` sequences), cleanly ignoring Tier-1 `ast-grep` rule documents.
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
        for map in crate::yaml_rule_severity::collect_yaml_rule_mappings(&val, source_hint)? {
            let Some(norm_val) =
                crate::yaml_rule_severity::normalize_scip_assertion_mapping(map, source_hint)?
            else {
                continue;
            };
            let parsed: ScipPathAssertionRule = serde_yaml::from_value(norm_val).map_err(|e| {
                format!("invalid scip_path_assertion schema in `{source_hint}`: {e}")
            })?;
            if parsed.id.trim().is_empty() {
                return Err(format!(
                    "scip_path_assertion in `{source_hint}` has empty `id`"
                ));
            }
            rules.push(parsed);
        }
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
    /// 0-based start column.
    pub start_col: usize,
    /// 1-based end line.
    pub end_line: usize,
    /// 0-based end column.
    pub end_col: usize,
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
    let cleaned = symbol.trim_end_matches(['.', '#', '(', ')', '/', '!']);
    cleaned
        .rsplit(['/', '#', ':', ' '])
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
                "SELECT file_path, symbol, start_line, start_col, end_line, end_col, role_flags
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
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })? {
                let (fp, sym, sl, sc, el, ec, rf) = row?;
                let start_1 = (sl.max(0) as usize) + 1;
                let start_col = sc.max(0) as usize;
                let end_1 = (el.max(sl).max(0) as usize) + 1;
                let end_col = ec.max(0) as usize;
                if (rf as i32 & SCIP_ROLE_DEFINITION) != 0
                    && let Some(n) = g.nodes.get_mut(&(fp.clone(), sym.clone()))
                {
                    n.def_line = start_1;
                }
                g.occurrences_by_file
                    .entry(fp)
                    .or_default()
                    .push(ScipGraphOccurrence {
                        symbol: sym,
                        start_line: start_1,
                        start_col,
                        end_line: end_1,
                        end_col,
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
                let (sl, sc, el, ec) = if occ.range.len() >= 3 {
                    let (rsl, rsc, rel, rec) = normalize_occ_range(&occ.range);
                    (
                        (rsl as usize) + 1,
                        rsc as usize,
                        (rel as usize) + 1,
                        rec as usize,
                    )
                } else {
                    (1, 0, 1, 0)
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
                        start_col: sc,
                        end_line: el,
                        end_col: ec,
                        role_flags: occ.symbol_roles,
                    });
            }
        }
    }

    fn lookup_symbol_kind(&self, local_fp: &str, symbol: &str) -> Option<&str> {
        if let Some(n) = self.nodes.get(&(local_fp.to_string(), symbol.to_string()))
            && !matches!(n.kind.as_str(), "UnspecifiedKind" | "Reference")
        {
            return Some(n.kind.as_str());
        }
        if let Some(defs) = self.symbol_defs.get(symbol) {
            for def_key in defs {
                if let Some(n) = self.nodes.get(def_key)
                    && !matches!(n.kind.as_str(), "UnspecifiedKind" | "Reference")
                {
                    return Some(n.kind.as_str());
                }
            }
        }
        None
    }

    fn ingest_parsed_index_pass2(&mut self, index: &ScipParsedIndex) {
        // Wire relationships once `symbol_defs` is populated across all merged documents.
        for doc in &index.documents {
            let fp = &doc.relative_path;

            let mut doc_impl_pairs: HashSet<(&str, &str)> = HashSet::new();
            for sym in &doc.symbols {
                for r in &sym.relationships {
                    if r.is_implementation
                        || r.rel_kind
                            .as_deref()
                            .is_some_and(|k| k.eq_ignore_ascii_case("IMPLEMENTS"))
                    {
                        doc_impl_pairs.insert((sym.symbol.as_str(), r.dst_symbol.as_str()));
                    }
                }
            }
            for er in &doc.relationships {
                if er.rel_kind.eq_ignore_ascii_case("IMPLEMENTS") {
                    doc_impl_pairs.insert((er.src_symbol.as_str(), er.dst_symbol.as_str()));
                }
            }

            // Enclosing definition edge synthesis using full `(line, col)` spans and
            // accurate occurrence role classification (`H17`, parity with `scip_ingest.rs`).
            let enc_defs: Vec<(&str, &[i32])> = doc
                .occurrences
                .iter()
                .filter(|o| {
                    !o.symbol.is_empty()
                        && (o.symbol_roles & SCIP_ROLE_DEFINITION) != 0
                        && o.enclosing_range.len() >= 3
                })
                .map(|o| (o.symbol.as_str(), o.enclosing_range.as_slice()))
                .collect();

            for occ in &doc.occurrences {
                if occ.symbol.is_empty()
                    || (occ.symbol_roles & SCIP_ROLE_DEFINITION) != 0
                    || occ.symbol.starts_with("local ")
                {
                    continue;
                }
                let occ_kind = self.lookup_symbol_kind(fp, &occ.symbol).map(str::to_string);
                for &(enc_sym, enc_range) in &enc_defs {
                    if enc_sym != occ.symbol && range_contains_span(enc_range, &occ.range) {
                        let enc_kind = self.lookup_symbol_kind(fp, enc_sym).map(str::to_string);
                        let is_impl_pair = doc_impl_pairs.contains(&(enc_sym, occ.symbol.as_str()));
                        let rel_kind = classify_scip_occurrence_rel_kind(
                            enc_sym,
                            enc_kind.as_deref(),
                            &occ.symbol,
                            occ_kind.as_deref(),
                            occ.symbol_roles,
                            is_impl_pair,
                        );
                        let dst_fp = self.resolve_dst_file(fp, &occ.symbol, None);
                        self.insert_relationship(
                            fp.clone(),
                            enc_sym.to_string(),
                            dst_fp,
                            occ.symbol.clone(),
                            rel_kind.to_string(),
                        );
                    }
                }
            }

            for sym in &doc.symbols {
                let src_kind = self
                    .lookup_symbol_kind(fp, &sym.symbol)
                    .map(str::to_string)
                    .or_else(|| Some(sym.kind.clone()));
                for r in &sym.relationships {
                    let dst_fp = self.resolve_dst_file(fp, &r.dst_symbol, r.dst_file_path.as_deref());
                    let dst_kind = self.lookup_symbol_kind(&dst_fp, &r.dst_symbol).map(str::to_string);
                    let rks: Vec<String> = if let Some(exp) = &r.rel_kind {
                        vec![exp.to_ascii_uppercase()]
                    } else {
                        proto_rel_to_classified_kinds(
                            &sym.symbol,
                            src_kind.as_deref(),
                            r,
                            dst_kind.as_deref(),
                        )
                        .map(|ks| ks.into_iter().map(str::to_string).collect())
                        .unwrap_or_else(|_| vec!["REFERENCES".to_string()])
                    };
                    for rk in rks {
                        self.insert_relationship(
                            fp.clone(),
                            sym.symbol.clone(),
                            dst_fp.clone(),
                            r.dst_symbol.clone(),
                            rk,
                        );
                    }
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
                if edge.dst_file_path == SCIP_EXTERNAL_FILE_SENTINEL
                    && let Some(resolved_fp) = self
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

fn rule_allows_edge_kind(rule: &ScipPathAssertionRule, rel_kind: &str) -> bool {
    if rule.edge_kinds.is_empty() {
        rel_kind.eq_ignore_ascii_case("CALLS")
    } else {
        rule.edge_kinds
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(rel_kind))
    }
}

fn is_non_ident_ast_kind(kind: &str) -> bool {
    matches!(
        kind,
        "comment"
            | "line_comment"
            | "block_comment"
            | "string"
            | "string_literal"
            | "string_fragment"
            | "template_string"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "regex"
            | "regex_pattern"
            | "char_literal"
            | "number"
            | "integer"
            | "float"
    )
}

fn extract_qualified_chain_segments<D: Doc>(node: &Node<'_, D>, out: &mut Vec<String>) -> bool {
    match node.kind().as_ref() {
        "identifier" | "property_identifier" | "field_identifier" | "type_identifier" => {
            let t = node.text().trim().to_string();
            if !t.is_empty() {
                out.push(t);
                return true;
            }
            false
        }
        "member_expression" => {
            if let (Some(obj), Some(prop)) = (node.field("object"), node.field("property"))
                && extract_qualified_chain_segments(&obj, out)
                && extract_qualified_chain_segments(&prop, out)
            {
                return true;
            }
            false
        }
        "attribute" => {
            if let (Some(obj), Some(attr)) = (node.field("object"), node.field("attribute"))
                && extract_qualified_chain_segments(&obj, out)
                && extract_qualified_chain_segments(&attr, out)
            {
                return true;
            }
            false
        }
        "selector_expression" => {
            if let (Some(op), Some(field)) = (node.field("operand"), node.field("field"))
                && extract_qualified_chain_segments(&op, out)
                && extract_qualified_chain_segments(&field, out)
            {
                return true;
            }
            false
        }
        "field_expression" => {
            if let (Some(val), Some(field)) = (node.field("value"), node.field("field"))
                && extract_qualified_chain_segments(&val, out)
                && extract_qualified_chain_segments(&field, out)
            {
                return true;
            }
            false
        }
        "scoped_identifier" | "scoped_type_identifier" => {
            if let (Some(path), Some(name)) = (node.field("path"), node.field("name"))
                && extract_qualified_chain_segments(&path, out)
                && extract_qualified_chain_segments(&name, out)
            {
                return true;
            }
            false
        }
        _ => false,
    }
}

fn collect_ast_identifiers_and_chains<D: Doc>(
    node: &Node<'_, D>,
    idents: &mut BTreeSet<String>,
    chains: &mut BTreeSet<String>,
) {
    let kind = node.kind();
    if is_non_ident_ast_kind(&kind) {
        return;
    }
    if matches!(
        kind.as_ref(),
        "identifier" | "property_identifier" | "field_identifier" | "type_identifier"
    ) {
        let t = node.text().trim().to_string();
        if !t.is_empty() {
            idents.insert(t);
        }
        return;
    }
    if matches!(
        kind.as_ref(),
        "member_expression"
            | "attribute"
            | "selector_expression"
            | "field_expression"
            | "scoped_identifier"
            | "scoped_type_identifier"
    ) {
        let mut segs = Vec::new();
        if extract_qualified_chain_segments(node, &mut segs) && segs.len() >= 2 {
            chains.insert(segs.join("::"));
        }
    }
    for child in node.children() {
        collect_ast_identifiers_and_chains(&child, idents, chains);
    }
}

fn normalize_symbol_descriptor_for_suffix_match(symbol: &str) -> String {
    let descriptor = symbol.split_whitespace().last().unwrap_or(symbol);
    let trimmed = descriptor.trim_end_matches(['.', '(', ')', '#', '!']);
    let mut normalized = trimmed.replace(['/', '#'], "::");
    while normalized.contains("::::") {
        normalized = normalized.replace("::::", "::");
    }
    normalized.trim_matches(':').to_string()
}

fn scip_node_matches_ast_refs(
    n_sym: &str,
    node: &ScipGraphNode,
    idents: &BTreeSet<String>,
    chains: &BTreeSet<String>,
) -> bool {
    if node.kind == "Reference" || n_sym.starts_with("local ") {
        return false;
    }
    let norm_sym = normalize_symbol_descriptor_for_suffix_match(n_sym);
    for q in chains {
        if norm_sym == *q || norm_sym.ends_with(&format!("::{q}")) {
            return true;
        }
    }
    let disp = node.display_name.trim();
    if disp.len() >= 2 {
        let tail = short_display_from_symbol(n_sym);
        if disp == tail && idents.contains(disp) {
            return true;
        }
    }
    false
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
            ) && let Some(lang) = detect_ast_language_from_path(file_path)
            {
                let grep = lang.ast_grep(src);
                let occs = graph.occurrences_by_file.get(file_path);
                let mut mode_a_seeded_any = false;
                for m in grep.root().find_all(pattern_str) {
                    let start_pos = m.start_pos();
                    let end_pos = m.end_pos();
                    let start_line = start_pos.line() + 1;
                    let start_col = start_pos.column(&m);
                    let end_line = (end_pos.line() + 1).max(start_line);
                    let end_col = end_pos.column(&m);
                    let m_start = (start_line, start_col);
                    let m_end = (end_line, end_col);
                    let matched_text = m.text().into_owned();
                    let mut seeds = Vec::new();

                    if let Some(file_occs) = occs {
                        for occ in file_occs {
                            let occ_start = (occ.start_line, occ.start_col);
                            let occ_end = (occ.end_line, occ.end_col);
                            if occ_start <= m_end && occ_end >= m_start {
                                let resolved_fp =
                                    graph.resolve_dst_file(file_path, &occ.symbol, None);
                                if graph
                                    .nodes
                                    .contains_key(&(file_path.clone(), occ.symbol.clone()))
                                {
                                    seeds.push((file_path.clone(), occ.symbol.clone()));
                                }
                                if resolved_fp != *file_path {
                                    seeds.push((resolved_fp, occ.symbol.clone()));
                                }
                            }
                        }
                    }

                    // Exact AST identifier / qualified-chain suffix binding (never raw substring `.contains()`)
                    // when SCIP index only populated `symbols` + `relationships` (`H17`).
                    if seeds.is_empty() {
                        let mut idents = BTreeSet::new();
                        let mut chains = BTreeSet::new();
                        collect_ast_identifiers_and_chains(&m, &mut idents, &mut chains);
                        if !idents.is_empty() || !chains.is_empty() {
                            for ((n_fp, n_sym), node) in &graph.nodes {
                                if scip_node_matches_ast_refs(n_sym, node, &idents, &chains) {
                                    seeds.push((n_fp.clone(), n_sym.clone()));
                                }
                            }
                        }
                    }

                    seeds.sort();
                    seeds.dedup();
                    if !seeds.is_empty() {
                        mode_a_seeded_any = true;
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
                // Fall through to Mode B when Mode A yields zero SCIP-seeded entrypoints (`H17`).
                if mode_a_seeded_any {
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
                if let Some(ref sym_glob) = sel.symbol_glob
                    && !scip_symbol_matches_glob(sym_glob, n_fp, n_sym, &node.display_name)
                {
                    continue;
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

    type NodeKey = (String, String);
    type ParentMap = BTreeMap<NodeKey, (Option<NodeKey>, String)>;

    let mut queue: VecDeque<(NodeKey, usize)> = VecDeque::new();
    let mut visited: BTreeMap<NodeKey, usize> = BTreeMap::new();
    // Parent map: `child -> (parent, rel_kind)`
    let mut parent_map: ParentMap = BTreeMap::new();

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

        if forbidden_hit.is_none()
            && let Some(mn) = rule
                .must_not_reach
                .iter()
                .find(|mn| scip_symbol_matches_glob(&mn.symbol_glob, cur_fp, cur_sym, disp))
        {
            forbidden_hit = Some((cur_key.clone(), mn.symbol_glob.clone()));
        }

        if hop >= max_hops {
            continue;
        }

        // 1. Direct outgoing SCIP relationships (restricted to `CALLS` by default; opt-in via `rule.edge_kinds`)
        if let Some(edges) = graph.outgoing.get(&cur_key) {
            for edge in edges {
                if !rule_allows_edge_kind(rule, &edge.rel_kind) {
                    continue;
                }
                let mut next_targets = vec![(edge.dst_file_path.clone(), edge.dst_symbol.clone())];
                // Also resolve `<external>` against `symbol_defs` if defined in another indexed file
                if edge.dst_file_path == SCIP_EXTERNAL_FILE_SENTINEL
                    && let Some(defs) = graph.symbol_defs.get(&edge.dst_symbol)
                {
                    next_targets.extend(defs.iter().cloned());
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
        let seed_step = ep.seed_nodes.first().map(&reconstruct_path).unwrap_or_default();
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
    rules: &[ScipPathAssertionRule],
    changed_files: &BTreeSet<String>,
    max_hops: usize,
) -> BTreeSet<(String, String)> {
    if changed_files.is_empty() {
        return BTreeSet::new();
    }

    let mut reverse_edges: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    for (src_key, edges) in &graph.outgoing {
        for edge in edges {
            if !rules.is_empty() && !rules.iter().any(|r| rule_allows_edge_kind(r, &edge.rel_kind)) {
                continue;
            }
            let dst_key = (edge.dst_file_path.clone(), edge.dst_symbol.clone());
            reverse_edges
                .entry(dst_key)
                .or_default()
                .push(src_key.clone());
            if edge.dst_file_path == SCIP_EXTERNAL_FILE_SENTINEL
                && let Some(defs) = graph.symbol_defs.get(&edge.dst_symbol)
            {
                for def_key in defs {
                    reverse_edges
                        .entry(def_key.clone())
                        .or_default()
                        .push(src_key.clone());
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
        let mut combined_cone =
            compute_graph_reverse_diff_cone(head_graph, rules, cf, max_rule_hops);
        if let Some(bg) = base_graph_opt {
            combined_cone.extend(compute_graph_reverse_diff_cone(
                bg,
                rules,
                cf,
                max_rule_hops,
            ));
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

    #[test]
    fn scip_bfs_restricts_to_calls_by_default_and_allows_explicit_edge_kinds_opt_in() {
        use crate::scip_ingest::{
            ScipExplicitRelationship, ScipParsedDocument, ScipParsedSymbol,
        };

        let sym_entry = "ts . app 1.0 `routes.ts`/handleOrder().";
        let sym_guard = "ts . auth 1.0 `auth.ts`/requireAuth().";
        let sym_sink = "ts . db 1.0 `sql.ts`/rawSqlQuery().";

        // `handleOrder` ONLY has `REFERENCES` to `requireAuth` and `TYPE_REF` to `rawSqlQuery` (NO `CALLS`!)
        let idx = ScipParsedIndex {
            documents: vec![
                ScipParsedDocument {
                    relative_path: "src/routes.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_entry.to_string(),
                        kind: "Function".to_string(),
                        display_name: "handleOrder".to_string(),
                        ..Default::default()
                    }],
                    occurrences: Vec::new(),
                    relationships: vec![
                        ScipExplicitRelationship {
                            src_symbol: sym_entry.to_string(),
                            dst_file_path: Some("src/auth.ts".to_string()),
                            dst_symbol: sym_guard.to_string(),
                            rel_kind: "REFERENCES".to_string(),
                        },
                        ScipExplicitRelationship {
                            src_symbol: sym_entry.to_string(),
                            dst_file_path: Some("src/sql.ts".to_string()),
                            dst_symbol: sym_sink.to_string(),
                            rel_kind: "TYPE_REF".to_string(),
                        },
                    ],
                },
                ScipParsedDocument {
                    relative_path: "src/auth.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_guard.to_string(),
                        kind: "Function".to_string(),
                        display_name: "requireAuth".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: "src/sql.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_sink.to_string(),
                        kind: "Function".to_string(),
                        display_name: "rawSqlQuery".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let graph = ScipCallGraph::from_parsed_index(&idx);

        // Default (`edge_kinds` empty -> CALLS only):
        // - `REFERENCES` to `requireAuth` must NOT satisfy `must_reach_any` -> MissingMustReachAny!
        // - `TYPE_REF` to `rawSqlQuery` must NOT trigger `must_not_reach` -> NO ReachedForbiddenSink!
        let default_rule = ScipPathAssertionRule {
            id: "SCIP-CALLS-ONLY".to_string(),
            rule_type: "scip_path_assertion".to_string(),
            severity: "block".to_string(),
            message: None,
            entrypoints: vec![ScipEntrypointSelector {
                file_glob: "src/routes.ts".to_string(),
                pattern: None,
                symbol_glob: None,
            }],
            must_reach_any: vec![ScipSymbolSelector {
                symbol_glob: "*::requireAuth(*)".to_string(),
            }],
            must_not_reach: vec![ScipSymbolSelector {
                symbol_glob: "*::rawSqlQuery(*)".to_string(),
            }],
            follow_implementations: true,
            max_hops: 5,
            edge_kinds: Vec::new(),
        };
        let v_default = evaluate_scip_assertions_single_graph(
            std::slice::from_ref(&default_rule),
            &graph,
            &BTreeMap::new(),
        );
        assert_eq!(v_default.len(), 1, "expected only MissingMustReachAny: {v_default:?}");
        assert_eq!(v_default[0].kind, ScipAssertionViolationKind::MissingMustReachAny);

        // Opt-in via `edge_kinds: ["CALLS", "REFERENCES", "TYPE_REF"]`:
        // - `REFERENCES` now satisfies `requireAuth`
        // - `TYPE_REF` now triggers `ReachedForbiddenSink`
        let mut opt_in_rule = default_rule;
        opt_in_rule.edge_kinds = vec![
            "CALLS".to_string(),
            "REFERENCES".to_string(),
            "TYPE_REF".to_string(),
        ];
        let v_opt_in =
            evaluate_scip_assertions_single_graph(&[opt_in_rule], &graph, &BTreeMap::new());
        assert_eq!(v_opt_in.len(), 1, "expected only ReachedForbiddenSink: {v_opt_in:?}");
        assert_eq!(v_opt_in[0].kind, ScipAssertionViolationKind::ReachedForbiddenSink);
    }

    #[test]
    fn scip_mode_a_rejects_one_char_contains_falls_back_to_mode_b_and_uses_col_spans() {
        use crate::scip_ingest::{
            SCIP_ROLE_READ_ACCESS, ScipExplicitRelationship, ScipParsedDocument,
            ScipParsedOccurrence, ScipParsedSymbol,
        };

        // 1. Dangerous 1-char symbol `a` (which reaches `requireAuth`) must NOT match
        //    `router.post("/api", handler)` via raw `.contains("a")`; when Mode A has empty
        //    seeds, Mode B must run and catch the unguarded `registerRoutes` symbol!
        let sym_one_char = "ts . app 1.0 `tiny.ts`/a().";
        let sym_guard = "ts . auth 1.0 `auth.ts`/requireAuth().";
        let sym_reg = "ts . app 1.0 `routes.ts`/registerRoutes().";
        let sym_sink = "ts . db 1.0 `sql.ts`/rawSqlQuery().";

        let idx = ScipParsedIndex {
            documents: vec![
                ScipParsedDocument {
                    relative_path: "src/tiny.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_one_char.to_string(),
                        kind: "Function".to_string(),
                        display_name: "a".to_string(),
                        ..Default::default()
                    }],
                    relationships: vec![ScipExplicitRelationship {
                        src_symbol: sym_one_char.to_string(),
                        dst_file_path: Some("src/auth.ts".to_string()),
                        dst_symbol: sym_guard.to_string(),
                        rel_kind: "CALLS".to_string(),
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: "src/routes.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_reg.to_string(),
                        kind: "Function".to_string(),
                        display_name: "registerRoutes".to_string(),
                        ..Default::default()
                    }],
                    relationships: vec![ScipExplicitRelationship {
                        src_symbol: sym_reg.to_string(),
                        dst_file_path: Some("src/sql.ts".to_string()),
                        dst_symbol: sym_sink.to_string(),
                        rel_kind: "CALLS".to_string(),
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: "src/auth.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_guard.to_string(),
                        kind: "Function".to_string(),
                        display_name: "requireAuth".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: "src/sql.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_sink.to_string(),
                        kind: "Function".to_string(),
                        display_name: "rawSqlQuery".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let graph = ScipCallGraph::from_parsed_index(&idx);
        let rule = ScipPathAssertionRule {
            id: "SCIP-NO-SUBSTR-FALLBACK".to_string(),
            rule_type: "scip_path_assertion".to_string(),
            severity: "block".to_string(),
            message: None,
            entrypoints: vec![ScipEntrypointSelector {
                file_glob: "src/routes.ts".to_string(),
                pattern: Some("router.$METHOD($PATH, $$$HANDLERS)".to_string()),
                symbol_glob: None,
            }],
            must_reach_any: vec![ScipSymbolSelector {
                symbol_glob: "*::requireAuth(*)".to_string(),
            }],
            must_not_reach: vec![ScipSymbolSelector {
                symbol_glob: "*::rawSqlQuery(*)".to_string(),
            }],
            follow_implementations: true,
            max_hops: 5,
            edge_kinds: Vec::new(),
        };
        let mut sources = BTreeMap::new();
        sources.insert(
            "src/routes.ts".to_string(),
            "router.post(\"/api/authenticate\", inlineUnindexedHandler);\n".to_string(),
        );
        let violations = evaluate_scip_assertions_single_graph(&[rule], &graph, &sources);
        assert_eq!(
            violations.len(),
            2,
            "1-char `a` must not seed Mode A; Mode B fallback must catch registerRoutes missing guard + sink: {violations:?}"
        );
        assert!(violations.iter().all(|v| v.entrypoint_symbol == "registerRoutes"));

        // 2. Full `(line, col)` spans prevent same-line functions from cross-contaminating CALLS edges!
        let sym_fn_a = "ts . app 1.0 `compact.ts`/fnA().";
        let sym_fn_b = "ts . app 1.0 `compact.ts`/fnB().";
        let compact_idx = ScipParsedIndex {
            documents: vec![ScipParsedDocument {
                relative_path: "src/compact.ts".to_string(),
                language: "TypeScript".to_string(),
                symbols: vec![
                    ScipParsedSymbol {
                        symbol: sym_fn_a.to_string(),
                        kind: "Function".to_string(),
                        display_name: "fnA".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: sym_fn_b.to_string(),
                        kind: "Function".to_string(),
                        display_name: "fnB".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: sym_guard.to_string(),
                        kind: "Function".to_string(),
                        display_name: "requireAuth".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: sym_sink.to_string(),
                        kind: "Function".to_string(),
                        display_name: "rawSqlQuery".to_string(),
                        ..Default::default()
                    },
                ],
                occurrences: vec![
                    // `function fnA(){requireAuth();} function fnB(){rawSqlQuery();}` all on line 0
                    ScipParsedOccurrence {
                        range: vec![0, 9, 12],
                        enclosing_range: vec![0, 0, 0, 30],
                        symbol: sym_fn_a.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    ScipParsedOccurrence {
                        range: vec![0, 15, 26],
                        enclosing_range: Vec::new(),
                        symbol: sym_guard.to_string(),
                        symbol_roles: SCIP_ROLE_READ_ACCESS,
                    },
                    ScipParsedOccurrence {
                        range: vec![0, 40, 43],
                        enclosing_range: vec![0, 31, 0, 61],
                        symbol: sym_fn_b.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    ScipParsedOccurrence {
                        range: vec![0, 46, 57],
                        enclosing_range: Vec::new(),
                        symbol: sym_sink.to_string(),
                        symbol_roles: SCIP_ROLE_READ_ACCESS,
                    },
                ],
                relationships: Vec::new(),
            }],
            ..Default::default()
        };
        let compact_graph = ScipCallGraph::from_parsed_index(&compact_idx);
        let fn_a_edges = compact_graph
            .outgoing
            .get(&("src/compact.ts".to_string(), sym_fn_a.to_string()))
            .expect("fnA edges");
        assert_eq!(fn_a_edges.len(), 1);
        assert_eq!(fn_a_edges[0].dst_symbol, sym_guard);
        let fn_b_edges = compact_graph
            .outgoing
            .get(&("src/compact.ts".to_string(), sym_fn_b.to_string()))
            .expect("fnB edges");
        assert_eq!(fn_b_edges.len(), 1);
        assert_eq!(fn_b_edges[0].dst_symbol, sym_sink);
    }

    #[test]
    fn scip_proto_is_reference_classifies_callable_calls_vs_non_callable_refs_consistently() {
        use crate::scip_ingest::{
            ScipParsedDocument, ScipParsedSymbol, ScipProtoRelationship,
            encode_scip_index_protobuf,
        };

        let sym_entry = "ts . app 1.0 `routes.ts`/handleUsers().";
        let sym_sink = "ts . db 1.0 `db.ts`/rawSqlQuery().";
        let sym_const = "ts . cfg 1.0 `cfg.ts`/AUTH_ENABLED.";
        let sym_type = "ts . types 1.0 `types.ts`/AuthGuard#";

        let index = ScipParsedIndex {
            documents: vec![
                ScipParsedDocument {
                    relative_path: "src/routes.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_entry.to_string(),
                        kind: "Function".to_string(),
                        display_name: "handleUsers".to_string(),
                        relationships: vec![
                            ScipProtoRelationship {
                                dst_symbol: sym_sink.to_string(),
                                is_reference: true,
                                ..Default::default()
                            },
                            ScipProtoRelationship {
                                dst_symbol: sym_const.to_string(),
                                is_reference: true,
                                ..Default::default()
                            },
                            ScipProtoRelationship {
                                dst_symbol: sym_type.to_string(),
                                is_reference: true,
                                ..Default::default()
                            },
                        ],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: "src/db.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_sink.to_string(),
                        kind: "Function".to_string(),
                        display_name: "rawSqlQuery".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: "src/cfg.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_const.to_string(),
                        kind: "Constant".to_string(),
                        display_name: "AUTH_ENABLED".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: "src/types.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_type.to_string(),
                        kind: "Interface".to_string(),
                        display_name: "AuthGuard".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        // Round-trip through binary `.scip` protobuf to verify real wire-format semantics.
        let bytes = encode_scip_index_protobuf(&index);
        let decoded = decode_scip_index_protobuf(&bytes).expect("decode proto");
        let graph = ScipCallGraph::from_parsed_index(&decoded);
        let edges = graph
            .outgoing
            .get(&("src/routes.ts".to_string(), sym_entry.to_string()))
            .expect("entry edges");
        assert!(
            edges
                .iter()
                .any(|e| e.dst_symbol == sym_sink && e.rel_kind == "CALLS"),
            "callable-to-callable proto is_reference must classify as CALLS: {edges:?}"
        );
        assert!(
            edges
                .iter()
                .any(|e| e.dst_symbol == sym_const && e.rel_kind == "REFERENCES"),
            "constant target proto is_reference must remain REFERENCES: {edges:?}"
        );
        assert!(
            edges
                .iter()
                .any(|e| e.dst_symbol == sym_type && e.rel_kind == "TYPE_REF"),
            "type target proto is_reference must classify as TYPE_REF: {edges:?}"
        );
    }

    #[test]
    fn adr0025_scip_assertions_unwrap_rules_sequence_and_resolve_omitted_or_invalid_severity() {
        let yaml = "\
id: BUNDLE-SCIP
rules:
  - id: SCIP-SEQ-OMITTED
    type: scip_path_assertion
    entrypoints:
      - file_glob: \"src/api/**\"
    must_not_reach:
      - symbol_glob: \"*raw_sql*\"
  - id: SCIP-SEQ-NULL
    type: scip_path_assertion
    severity: null
    entrypoints:
      - file_glob: \"src/api/**\"
    must_not_reach:
      - symbol_glob: \"*exec*\"
  - id: AST-IGNORED
    language: Rust
    rule:
      pattern: todo!()
";
        let rules = load_scip_assertions_from_yaml_str(yaml, "bundle.yml").expect("parse bundle");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].id, "SCIP-SEQ-OMITTED");
        assert_eq!(rules[0].severity, "block");
        assert_eq!(rules[1].id, "SCIP-SEQ-NULL");
        assert_eq!(rules[1].severity, "block");

        let bad_sev_yaml = "\
rules:
  - id: SCIP-BAD-SEV
    type: scip_path_assertion
    severity: \"   \"
    entrypoints:
      - file_glob: \"src/api/**\"
    must_not_reach:
      - symbol_glob: \"*exec*\"
";
        assert!(load_scip_assertions_from_yaml_str(bad_sev_yaml, "bad.yml").is_err());
    }
}
