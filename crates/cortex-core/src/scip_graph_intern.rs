//! Interned `FileId`/`SymbolId` SCIP call-graph representation with `O(1)` file-indexed
//! occurrence lookup and backward BFS reverse diff-cone pruning for large monorepos.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

const EXTERNAL_FILE_SENTINEL: &str = "<external>";

/// Compact interned file-path identifier (`O(1)` index into `occurrences_by_file`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId(pub u32);

/// Compact interned SCIP symbol identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymbolId(pub u32);

/// Append-only bidirectional string interner mapping strings to dense `u32` IDs.
#[derive(Debug, Clone, Default)]
pub struct StringInterner {
    to_id: HashMap<String, u32>,
    strings: Vec<String>,
}

impl StringInterner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern(&mut self, value: &str) -> u32 {
        if let Some(&id) = self.to_id.get(value) {
            return id;
        }
        let id = self.strings.len() as u32;
        self.strings.push(value.to_string());
        self.to_id.insert(value.to_string(), id);
        id
    }

    #[inline]
    pub fn get_id(&self, value: &str) -> Option<u32> {
        self.to_id.get(value).copied()
    }

    #[inline]
    pub fn resolve(&self, id: u32) -> Option<&str> {
        self.strings.get(id as usize).map(String::as_str)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.strings.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.strings.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InternedOccurrence {
    pub symbol: SymbolId,
    /// 1-based start line.
    pub start_line: usize,
    /// 1-based end line.
    pub end_line: usize,
    pub role_flags: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternedGraphEdge {
    pub dst_file: FileId,
    pub dst_symbol: SymbolId,
    pub rel_kind: String,
}

/// Dense interned SCIP call & implementation graph supporting `O(1)` occurrence lookup by
/// [`FileId`] and bounded reverse BFS diff-cone computation.
#[derive(Debug, Clone, Default)]
pub struct InternedScipGraph {
    pub files: StringInterner,
    pub symbols: StringInterner,
    pub occurrences_by_file: Vec<Vec<InternedOccurrence>>,
    pub nodes_by_file: Vec<Vec<SymbolId>>,
    pub outgoing: HashMap<(FileId, SymbolId), Vec<InternedGraphEdge>>,
    pub reverse_edges: HashMap<(FileId, SymbolId), Vec<(FileId, SymbolId)>>,
    pub impl_reverse: HashMap<(FileId, SymbolId), Vec<(FileId, SymbolId)>>,
    pub symbol_defs: HashMap<SymbolId, Vec<(FileId, SymbolId)>>,
}

impl InternedScipGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern_file(&mut self, file_path: &str) -> FileId {
        let id = self.files.intern(file_path);
        let idx = id as usize;
        if self.occurrences_by_file.len() <= idx {
            self.occurrences_by_file.resize_with(idx + 1, Vec::new);
        }
        if self.nodes_by_file.len() <= idx {
            self.nodes_by_file.resize_with(idx + 1, Vec::new);
        }
        FileId(id)
    }

    pub fn intern_symbol(&mut self, symbol: &str) -> SymbolId {
        SymbolId(self.symbols.intern(symbol))
    }

    pub fn add_node(&mut self, file_path: &str, symbol: &str, is_definition: bool) {
        let fid = self.intern_file(file_path);
        let sid = self.intern_symbol(symbol);
        let file_syms = &mut self.nodes_by_file[fid.0 as usize];
        if !file_syms.contains(&sid) {
            file_syms.push(sid);
        }
        if is_definition && !symbol.starts_with("local ") {
            let defs = self.symbol_defs.entry(sid).or_default();
            if !defs.contains(&(fid, sid)) {
                defs.push((fid, sid));
            }
        }
    }

    pub fn add_occurrence(
        &mut self,
        file_path: &str,
        symbol: &str,
        start_line: usize,
        end_line: usize,
        role_flags: i32,
    ) {
        let fid = self.intern_file(file_path);
        let sid = self.intern_symbol(symbol);
        self.occurrences_by_file[fid.0 as usize].push(InternedOccurrence {
            symbol: sid,
            start_line,
            end_line,
            role_flags,
        });
    }

    pub fn add_edge(
        &mut self,
        src_file: &str,
        src_symbol: &str,
        dst_file: &str,
        dst_symbol: &str,
        rel_kind: &str,
    ) {
        let sf = self.intern_file(src_file);
        let ss = self.intern_symbol(src_symbol);
        let df = self.intern_file(dst_file);
        let ds = self.intern_symbol(dst_symbol);

        let src_syms = &mut self.nodes_by_file[sf.0 as usize];
        if !src_syms.contains(&ss) {
            src_syms.push(ss);
        }
        let dst_syms = &mut self.nodes_by_file[df.0 as usize];
        if !dst_syms.contains(&ds) {
            dst_syms.push(ds);
        }

        self.outgoing
            .entry((sf, ss))
            .or_default()
            .push(InternedGraphEdge {
                dst_file: df,
                dst_symbol: ds,
                rel_kind: rel_kind.to_string(),
            });

        self.reverse_edges
            .entry((df, ds))
            .or_default()
            .push((sf, ss));

        if rel_kind.eq_ignore_ascii_case("IMPLEMENTS") {
            // Forward dispatch follows `interface (dst) -> impl (src)`, so reverse traversal
            // from a changed implementation walks back to its interface (`src -> dst`).
            self.impl_reverse
                .entry((sf, ss))
                .or_default()
                .push((df, ds));
        }
    }

    /// Build an [`InternedScipGraph`] from primitive node, edge, and occurrence iterators.
    pub fn from_call_graph_parts<'a, N, E, O>(nodes: N, edges: E, occurrences: O) -> Self
    where
        N: IntoIterator<Item = (&'a str, &'a str, bool)>,
        E: IntoIterator<Item = (&'a str, &'a str, &'a str, &'a str, &'a str)>,
        O: IntoIterator<Item = (&'a str, &'a str, usize, usize, i32)>,
    {
        let mut graph = Self::new();
        for (file_path, symbol, is_def) in nodes {
            graph.add_node(file_path, symbol, is_def);
        }
        for (sf, ss, df, ds, rel_kind) in edges {
            graph.add_edge(sf, ss, df, ds, rel_kind);
        }
        for (file_path, symbol, start_line, end_line, role_flags) in occurrences {
            graph.add_occurrence(file_path, symbol, start_line, end_line, role_flags);
        }
        graph
    }

    /// `O(1)` lookup of all occurrences in `file_id`.
    #[inline]
    pub fn occurrences_for_file(&self, file_id: FileId) -> &[InternedOccurrence] {
        self.occurrences_by_file
            .get(file_id.0 as usize)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Compute the reverse diff-cone of `(file_path, symbol)` pairs that can reach any symbol in
    /// `changed_files` within `max_hops` backward hops (traversing `reverse_edges`, `<external>`
    /// symbol references, and `impl_reverse` dynamic-dispatch edges).
    pub fn compute_reverse_diff_cone(
        &self,
        changed_files: &BTreeSet<String>,
        max_hops: usize,
    ) -> BTreeSet<(String, String)> {
        if changed_files.is_empty() {
            return BTreeSet::new();
        }

        let external_fid = self.files.get_id(EXTERNAL_FILE_SENTINEL).map(FileId);
        let mut visited: HashSet<(FileId, SymbolId)> = HashSet::new();
        let mut queue: VecDeque<((FileId, SymbolId), usize)> = VecDeque::new();

        for file in changed_files {
            if let Some(fid_raw) = self.files.get_id(file) {
                let fid = FileId(fid_raw);
                if let Some(syms) = self.nodes_by_file.get(fid.0 as usize) {
                    for &sid in syms {
                        if visited.insert((fid, sid)) {
                            queue.push_back(((fid, sid), 0));
                        }
                    }
                }
            }
        }

        while let Some((cur, hop)) = queue.pop_front() {
            if hop >= max_hops {
                continue;
            }
            if let Some(callers) = self.reverse_edges.get(&cur) {
                for &caller in callers {
                    if visited.insert(caller) {
                        queue.push_back((caller, hop + 1));
                    }
                }
            }
            if let Some(ext_fid) = external_fid {
                if cur.0 != ext_fid {
                    if let Some(ext_callers) = self.reverse_edges.get(&(ext_fid, cur.1)) {
                        for &caller in ext_callers {
                            if visited.insert(caller) {
                                queue.push_back((caller, hop + 1));
                            }
                        }
                    }
                }
            }
            if let Some(interfaces) = self.impl_reverse.get(&cur) {
                for &iface in interfaces {
                    if visited.insert(iface) {
                        queue.push_back((iface, hop + 1));
                    }
                }
            }
        }

        let mut out = BTreeSet::new();
        for (fid, sid) in visited {
            if let (Some(f), Some(s)) = (self.files.resolve(fid.0), self.symbols.resolve(sid.0)) {
                out.insert((f.to_string(), s.to_string()));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interned_graph_o1_occurrences_and_reverse_diff_cone() {
        let mut g = InternedScipGraph::new();
        g.add_node("routes/admin.ts", "routes/admin.ts::handleAdmin()", true);
        g.add_node("services/repo.ts", "services/repo.ts::RepoInterface()", true);
        g.add_node("services/sql_repo.ts", "services/sql_repo.ts::SqlRepoImpl()", true);
        g.add_node("routes/unrelated.ts", "routes/unrelated.ts::health()", true);

        g.add_edge(
            "routes/admin.ts",
            "routes/admin.ts::handleAdmin()",
            "services/repo.ts",
            "services/repo.ts::RepoInterface()",
            "CALLS",
        );
        g.add_edge(
            "services/sql_repo.ts",
            "services/sql_repo.ts::SqlRepoImpl()",
            "services/repo.ts",
            "services/repo.ts::RepoInterface()",
            "IMPLEMENTS",
        );
        g.add_occurrence(
            "routes/admin.ts",
            "routes/admin.ts::handleAdmin()",
            10,
            20,
            1,
        );

        let admin_fid = FileId(g.files.get_id("routes/admin.ts").expect("fid"));
        assert_eq!(g.occurrences_for_file(admin_fid).len(), 1);
        assert_eq!(g.occurrences_for_file(admin_fid)[0].start_line, 10);

        let mut changed = BTreeSet::new();
        changed.insert("services/sql_repo.ts".to_string());
        let cone = g.compute_reverse_diff_cone(&changed, 5);
        assert!(cone.contains(&(
            "routes/admin.ts".to_string(),
            "routes/admin.ts::handleAdmin()".to_string()
        )));
        assert!(!cone.contains(&(
            "routes/unrelated.ts".to_string(),
            "routes/unrelated.ts::health()".to_string()
        )));
    }
}
