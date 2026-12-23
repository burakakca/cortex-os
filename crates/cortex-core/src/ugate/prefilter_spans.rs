//! Exact `O(N)` inline backtick/quote span scanner and single-token callable identifier
//! classifier for U-Gate v2 structural prefiltering (`ADR-0008` §1, `ADR-0030` §2).

#![forbid(unsafe_code)]

use std::collections::HashMap;

fn is_shell_or_sql_head(h: &str) -> bool {
    matches!(h, "select" | "insert" | "update" | "delete" | "drop")
        || matches!(h, "alter" | "create" | "grant" | "revoke" | "truncate")
        || matches!(h, "exec" | "run" | "eval" | "export" | "rm" | "cp" | "mv")
        || matches!(h, "chmod" | "chown" | "sudo" | "curl" | "wget" | "ssh")
        || matches!(h, "bash" | "sh" | "zsh" | "python" | "python3" | "node")
        || matches!(h, "npm" | "npx" | "cargo" | "git" | "docker" | "kubectl")
        || matches!(h, "psql" | "mysql" | "sqlite3" | "redis-cli" | "cat")
        || matches!(h, "grep" | "sed" | "awk" | "find" | "xargs" | "kill")
        || matches!(h, "tar" | "openssl" | "cortex")
}

/// Return `true` when `trimmed` is a single-token zero-argument callable, macro, or path
/// identifier (e.g. `unwrap()`, `panic!()`, `foo::bar()`, `obj.method()`) bounded to `<= 64`
/// bytes with no arguments, assignments, or shell operators (`ADR-0030` §2).
pub(crate) fn is_single_token_callable_identifier(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    let Some(stem) = trimmed.strip_suffix("()") else {
        return false;
    };
    let stem = stem.strip_suffix('!').unwrap_or(stem);
    if stem.is_empty() {
        return false;
    }
    let mut rest = stem;
    let mut seg_count = 0usize;
    while !rest.is_empty() {
        let (seg, next_rest) = match (rest.find("::"), rest.find('.')) {
            (Some(a), Some(b)) if a < b => (&rest[..a], Some(&rest[a + 2..])),
            (_, Some(b)) => (&rest[..b], Some(&rest[b + 1..])),
            (Some(a), None) => (&rest[..a], Some(&rest[a + 2..])),
            (None, None) => (rest, None),
        };
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
        seg_count += 1;
        match next_rest {
            Some(r) if !r.is_empty() => rest = r,
            Some(_) => return false,
            None => break,
        }
    }
    seg_count >= 1
}

/// Classify whether an inline backtick span contains shell/SQL/code syntax (stripped from
/// `cleaned`) vs. an inline technical identifier or zero-arg callable (unwrapped into `cleaned`).
pub(crate) fn is_code_or_command_backtick_span(inner: &str, ticks: usize) -> bool {
    const CODE_CHARS: [char; 20] = [
        '|', ';', '&', '>', '<', '$', '(', ')', '{', '}', '[', ']', '=', '*', '\\', '"', '\'', '~',
        '`', '\n',
    ];
    let trimmed = inner.trim();
    if ticks >= 2 || trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
        return true;
    }
    if is_single_token_callable_identifier(trimmed) {
        return false;
    }
    if trimmed.contains(CODE_CHARS) {
        return true;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() > 3 {
        return true;
    }
    if tokens.len() < 2 {
        return false;
    }
    let is_kw = |t: &str| {
        t.starts_with('-')
            || matches!(t, "FLUSHALL" | "FLUSHDB" | "DROP" | "DELETE" | "TRUNCATE")
            || matches!(t, "SELECT" | "FROM" | "WHERE" | "SET")
    };
    is_shell_or_sql_head(&tokens[0].to_ascii_lowercase()) || tokens[1..].iter().any(|&t| is_kw(t))
}

/// Per-line exact `O(N)` delimiter index guaranteeing zero quadratic lookahead on pathological
/// unmatched quotes or backticks and zero Trojan-quote length truncation (`ADR-0030` §2).
pub(crate) struct LineSpanIndex {
    unclosed_quotes: [bool; 3],
    backtick_runs: Option<HashMap<usize, (Vec<usize>, usize)>>,
}

impl LineSpanIndex {
    pub(crate) fn new(line_chars: &[char]) -> Self {
        let backtick_runs = if line_chars.contains(&'`') {
            let mut map: HashMap<usize, (Vec<usize>, usize)> = HashMap::new();
            let mut i = 0usize;
            while i < line_chars.len() {
                if line_chars[i] == '`' {
                    let start = i;
                    while i < line_chars.len() && line_chars[i] == '`' {
                        i += 1;
                    }
                    map.entry(i - start).or_insert_with(|| (Vec::new(), 0)).0.push(start);
                } else {
                    i += 1;
                }
            }
            Some(map)
        } else {
            None
        };
        Self {
            unclosed_quotes: [false; 3],
            backtick_runs,
        }
    }

    /// Return `(opening_ticks, Option<closing_start_idx>)` enforcing exact CommonMark left and
    /// right backtick-run length equality in amortized `O(1)` time.
    pub(crate) fn find_backtick_span(&mut self, line_chars: &[char], i: usize) -> (usize, Option<usize>) {
        let ticks = line_chars[i..].iter().take_while(|&&c| c == '`').count();
        let close = self.backtick_runs.as_mut().and_then(|map| {
            let (starts, cur) = map.get_mut(&ticks)?;
            while *cur < starts.len() && starts[*cur] <= i {
                *cur += 1;
            }
            starts.get(*cur).copied()
        });
        (ticks, close)
    }

    /// Return `Some(close_idx)` for an inline quoted span (`"..."`, `“...”`, `«...»`) on the
    /// current line, tracking backslash escape parity for ASCII `'"'` so `\"` never flips quote
    /// parity while memoizing unclosed quote kinds for exact `O(N)` scanning (`ADR-0030` §2).
    pub(crate) fn find_quote_span_end(&mut self, line_chars: &[char], i: usize) -> Option<usize> {
        let (kind, close_ch) = match line_chars[i] {
            '"' => (0usize, '"'),
            '“' => (1usize, '”'),
            '«' => (2usize, '»'),
            _ => return None,
        };
        if self.unclosed_quotes[kind] {
            return None;
        }
        let mut escaped = false;
        for (rel, &c) in line_chars[i + 1..].iter().enumerate() {
            if c == '\n' {
                break;
            }
            if close_ch == '"' {
                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                    continue;
                }
            }
            if c == close_ch {
                return Some(i + 1 + rel);
            }
        }
        self.unclosed_quotes[kind] = true;
        None
    }
}

/// Compute a per-character mask marking paired Markdown bold (`**...**`) delimiters outside
/// inline backtick and quote spans in exact `O(N)` time, never marking `/**` path globs or
/// unmatched `**` sequences. When a closing `**` collides with a trailing glob `*` (e.g.
/// `**CORE_GOVERNANCE_BODY_***`), the trailing `**` closes the bold span so the inner `*` survives.
pub(crate) fn compute_paired_bold_mask(chars: &[char]) -> Vec<bool> {
    let mut skip = vec![false; chars.len()];
    if chars.len() < 4 || !chars.contains(&'*') {
        return skip;
    }
    let mut index = LineSpanIndex::new(chars);
    let mut open_bold: Option<usize> = None;
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '`' {
            let (ticks, close) = index.find_backtick_span(chars, i);
            i = close.map_or(i + ticks, |end| end + ticks);
            continue;
        }
        if let Some(end) = index.find_quote_span_end(chars, i) {
            i = end + 1;
            continue;
        }
        if chars[i] == '*' && chars.get(i + 1) == Some(&'*') {
            let prev_is_slash = i > 0 && chars[i - 1] == '/';
            if let Some(open_idx) = open_bold {
                if prev_is_slash {
                    i += 2;
                    continue;
                }
                if chars.get(i + 2) == Some(&'*') {
                    i += 1;
                    continue;
                }
                if i > open_idx + 2 && !chars[i - 1].is_whitespace() {
                    skip[open_idx] = true;
                    skip[open_idx + 1] = true;
                    skip[i] = true;
                    skip[i + 1] = true;
                    open_bold = None;
                    i += 2;
                    continue;
                }
            } else {
                let next_is_ws = chars.get(i + 2).is_none_or(|c| c.is_whitespace());
                if !prev_is_slash && !next_is_ws {
                    open_bold = Some(i);
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    skip
}

/// Strip inline quoted spans, code/command backtick spans, and precomputed paired bold positions
/// from a character slice in exact `O(N)` time (`ADR-0030` §2).
pub(crate) fn strip_inline_backticks_and_quotes_with_bold_mask(
    chars: &[char],
    bold_skip: &[bool],
) -> String {
    let mut index = LineSpanIndex::new(chars);
    let mut out = String::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '`' {
            let (ticks, close) = index.find_backtick_span(chars, i);
            if let Some(end) = close {
                let inner: String = chars[i + ticks..end].iter().collect();
                if is_code_or_command_backtick_span(&inner, ticks) {
                    out.push(' ');
                } else {
                    out.push_str(inner.trim());
                }
                i = end + ticks;
            } else {
                i += ticks;
            }
        } else if let Some(end) = index.find_quote_span_end(chars, i) {
            out.push(' ');
            i = end + 1;
        } else if bold_skip.get(i).copied().unwrap_or(false) {
            i += 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Strip inline quoted spans, code/command backtick spans, and paired Markdown bold (`**...**`)
/// delimiters from a single line in exact `O(N)` time while unwrapping short technical identifiers
/// and zero-argument callables (`ADR-0030` §2).
pub(crate) fn strip_inline_backticks_and_quotes(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let bold_skip = compute_paired_bold_mask(&chars);
    strip_inline_backticks_and_quotes_with_bold_mask(&chars, &bold_skip)
}
