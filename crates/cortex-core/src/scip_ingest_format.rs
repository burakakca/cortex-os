//! SCIP descriptor display-name derivation, `SymbolInformation.Kind` mapping, Markdown
//! documentation sanitization, and clean word/delimiter-balanced summary truncation.

#![forbid(unsafe_code)]

use crate::util::truncate_utf8_bytes;

pub(crate) fn scip_kind_id_to_name(kind_id: i32) -> &'static str {
    match kind_id {
        0 => "UnspecifiedKind",
        3 => "AssociatedType",
        7 => "Class",
        8 => "Constant",
        9 => "Constructor",
        11 => "Enum",
        12 => "EnumMember",
        15 | 77 | 79 => "Field",
        16 => "File",
        17 => "Function",
        18 | 41 | 45 | 81 => "Property",
        21 => "Interface",
        25 => "Macro",
        26 | 66 | 67 | 68 | 69 | 70 | 74 | 76 | 80 => "Method",
        29 => "Module",
        30 => "Namespace",
        35 => "Package",
        37 | 44 | 52 => "Parameter",
        42 => "Protocol",
        49 => "Struct",
        53 => "Trait",
        54 => "Type",
        55 => "TypeAlias",
        56 => "TypeClass",
        58 => "TypeParameter",
        59 => "Union",
        61 | 82 => "Variable",
        _ => "Symbol",
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn scip_kind_name_to_id(kind: &str) -> u64 {
    match kind {
        "UnspecifiedKind" => 0,
        "AssociatedType" => 3,
        "Class" => 7,
        "Constant" => 8,
        "Constructor" => 9,
        "Enum" => 11,
        "EnumMember" => 12,
        "Field" => 15,
        "File" => 16,
        "Function" => 17,
        "Interface" => 21,
        "Macro" => 25,
        "Method" => 26,
        "Module" => 29,
        "Namespace" => 30,
        "Package" => 35,
        "Parameter" => 37,
        "Property" => 41,
        "Protocol" => 42,
        "Struct" => 49,
        "Trait" => 53,
        "Type" => 54,
        "TypeAlias" => 55,
        "TypeClass" => 56,
        "TypeParameter" => 58,
        "Union" => 59,
        "Variable" | "Local" => 61,
        _ => 0,
    }
}

fn find_matching_open_paren_outside_ticks(s: &str, close_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(close_idx) != Some(&b')') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_ticks = false;
    let mut i = close_idx;
    loop {
        match bytes[i] {
            b'`' => in_ticks = !in_ticks,
            b')' if !in_ticks => depth += 1,
            b'(' if !in_ticks => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    None
}

pub(crate) fn find_matching_close_bracket_outside_ticks(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_ticks = false;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'`' => in_ticks = !in_ticks,
            b'[' if !in_ticks => depth += 1,
            b']' if !in_ticks => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Unwrap a single enclosing SCIP backtick span (`` `foo` `` -> `"foo"`, unescaping SCIP doubled
/// `` `` `` -> `` ` ``) without stripping mismatched outer backticks across multiple spans such as
/// `` "`Foo` + `Bar`" ``.
pub(crate) fn unwrap_scip_backticks(s: &str) -> String {
    let trimmed = s.trim();
    if let Some(inner) = trimmed.strip_prefix('`').and_then(|r| r.strip_suffix('`')) {
        let bytes = inner.as_bytes();
        let mut i = 0usize;
        let mut has_unescaped_tick = false;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                if bytes.get(i + 1) == Some(&b'`') {
                    i += 2;
                    continue;
                }
                has_unescaped_tick = true;
                break;
            }
            i += 1;
        }
        if !has_unescaped_tick {
            return inner.replace("``", "`");
        }
    }
    trimmed.to_string()
}

pub(crate) fn is_scip_parameter_descriptor(symbol: &str) -> bool {
    let desc = crate::scip_prune::strip_scip_symbol_prefix(symbol).trim();
    if let Some(close_idx) = desc.len().checked_sub(1)
        && desc.as_bytes().get(close_idx) == Some(&b')')
        && let Some(open_idx) = find_matching_open_paren_outside_ticks(desc, close_idx)
    {
        return desc[..open_idx].ends_with(").");
    }
    false
}

fn last_segment_outside_ticks_and_brackets<'a>(s: &'a str, delims: &[u8]) -> &'a str {
    let bytes = s.as_bytes();
    let mut in_ticks = false;
    let mut bracket_depth = 0usize;
    let mut last_split: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'`' => in_ticks = !in_ticks,
            b'[' if !in_ticks => bracket_depth += 1,
            b']' if !in_ticks => bracket_depth = bracket_depth.saturating_sub(1),
            _ if !in_ticks && bracket_depth == 0 && delims.contains(&b) && i + 1 < bytes.len() => {
                last_split = Some(i + 1);
            }
            _ => {}
        }
    }
    match last_split {
        Some(pos) => &s[pos..],
        None => s,
    }
}

pub(crate) fn derive_display_name(symbol: &str, explicit_display: &str) -> String {
    let trimmed = explicit_display.trim();
    if !trimmed.is_empty() {
        return truncate_utf8_bytes(trimmed, 512).to_string();
    }
    if symbol.starts_with("local ") {
        return truncate_utf8_bytes(symbol, 512).to_string();
    }
    let desc = crate::scip_prune::strip_scip_symbol_prefix(symbol).trim();
    if desc.is_empty() {
        return truncate_utf8_bytes(symbol, 512).to_string();
    }

    // SCIP Parameter descriptor: `...method().(param)` -> `"param"`.
    if let Some(close_idx) = desc.len().checked_sub(1)
        && desc.as_bytes().get(close_idx) == Some(&b')')
        && let Some(open_idx) = find_matching_open_paren_outside_ticks(desc, close_idx)
        && desc[..open_idx].ends_with(").")
    {
        let param_name = unwrap_scip_backticks(&desc[open_idx + 1..close_idx]);
        if !param_name.is_empty() {
            return truncate_utf8_bytes(&param_name, 512).to_string();
        }
    }

    // Strip method disambiguator `(...).` (e.g. `Foo#bar(String, int).`, `Foo#bar(String[]).`) or `()`.
    let without_disambig = if desc.ends_with(").") {
        let close_paren = desc.len() - 2;
        find_matching_open_paren_outside_ticks(desc, close_paren)
            .map_or(desc, |open| &desc[..open])
    } else if let Some(stripped) = desc.strip_suffix("()") {
        stripped
    } else {
        desc
    };

    let cleaned = without_disambig.trim_end_matches(['.', '#', '!', '/', ':']);
    let slash_tail = last_segment_outside_ticks_and_brackets(cleaned, b"/");

    // Rust `impl#[Type]member` / `impl#[`Vec<T, A>`]len` / `impl#[Type][Trait]fmt`.
    if let Some(after_impl) = slash_tail.strip_prefix("impl#")
        && after_impl.starts_with('[')
        && let Some(first_close) = find_matching_close_bracket_outside_ticks(after_impl, 0)
    {
        let mut cursor = first_close + 1;
        while cursor < after_impl.len() && after_impl.as_bytes()[cursor] == b'[' {
            if let Some(next_close) = find_matching_close_bracket_outside_ticks(after_impl, cursor)
            {
                cursor = next_close + 1;
            } else {
                break;
            }
        }
        let member_raw = last_segment_outside_ticks_and_brackets(&after_impl[cursor..], b"#:");
        let member = unwrap_scip_backticks(member_raw);
        if !member.is_empty() {
            return truncate_utf8_bytes(&member, 512).to_string();
        }
        // Preserve synthetic bare `impl#[Type]` as `"[Type]"` so slice-impl filtering recognizes it.
        return truncate_utf8_bytes(&after_impl[..=first_close], 512).to_string();
    }

    let leaf = last_segment_outside_ticks_and_brackets(slash_tail, b"#:");
    let unwrapped = unwrap_scip_backticks(leaf);
    let result = if unwrapped.is_empty() {
        symbol
    } else {
        unwrapped.as_str()
    };
    truncate_utf8_bytes(result, 512).to_string()
}

fn parse_markdown_fence_opener(trimmed: &str) -> Option<(char, usize)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let rest = &trimmed[count * first.len_utf8()..];
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some((first, count))
}

fn is_markdown_fence_closer(trimmed: &str, fence_char: char, min_len: usize) -> bool {
    let count = trimmed.chars().take_while(|&c| c == fence_char).count();
    count >= min_len && trimmed[count * fence_char.len_utf8()..].trim().is_empty()
}

fn extract_fence_only_body(entry: &str) -> Option<String> {
    let lines: Vec<&str> = entry.lines().skip_while(|l| l.trim().is_empty()).collect();
    let last_non_empty = lines.iter().rposition(|l| !l.trim().is_empty())?;
    let active = &lines[..=last_non_empty];
    if active.len() < 2 {
        return None;
    }
    let (fc, flen) = parse_markdown_fence_opener(active[0].trim())?;
    if !is_markdown_fence_closer(active[active.len() - 1].trim(), fc, flen) {
        return None;
    }
    for line in &active[1..active.len() - 1] {
        if is_markdown_fence_closer(line.trim(), fc, flen) {
            return None;
        }
    }
    let inner = active[1..active.len() - 1]
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    Some(inner)
}

fn is_markdown_link_ref_definition(trimmed: &str) -> bool {
    if !trimmed.starts_with('[') {
        return false;
    }
    let Some((label, after)) = trimmed.split_once("]:") else {
        return false;
    };
    if label.len() <= 1 || label[1..].contains(']') {
        return false;
    }
    let target = after.trim();
    if target.is_empty() {
        return false;
    }
    // Single target URL/path, optionally followed by a CommonMark quoted/parenthesized title.
    let mut parts = target.splitn(2, char::is_whitespace);
    let url = parts.next().unwrap_or("");
    if url.is_empty() {
        return false;
    }
    match parts.next().map(str::trim) {
        None | Some("") => true,
        Some(title) => {
            (title.starts_with('"') && title.ends_with('"') && title.len() >= 2)
                || (title.starts_with('\'') && title.ends_with('\'') && title.len() >= 2)
                || (title.starts_with('(') && title.ends_with(')') && title.len() >= 2)
        }
    }
}

fn unwrap_intradoc_links_outside_ticks(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut open_tick_len: Option<usize> = None;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run_start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let run_len = i - run_start;
            match open_tick_len {
                None => open_tick_len = Some(run_len),
                Some(expected) if expected == run_len => open_tick_len = None,
                Some(_) => {}
            }
            out.push_str(&line[run_start..i]);
            continue;
        }
        if open_tick_len.is_none()
            && bytes[i] == b'['
            && bytes.get(i + 1) == Some(&b'`')
            && let Some(rel_tick_end) = line[i + 2..].find('`')
        {
            let tick_end = i + 2 + rel_tick_end;
            if bytes.get(tick_end + 1) == Some(&b']') {
                let code_span = &line[i + 1..=tick_end];
                let mut next = tick_end + 2;
                if bytes.get(next) == Some(&b'(') {
                    let mut depth = 0usize;
                    let mut j = next;
                    while j < bytes.len() {
                        match bytes[j] {
                            b'(' => depth += 1,
                            b')' => {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    next = j + 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                } else if bytes.get(next) == Some(&b'[')
                    && let Some(close_ref) = find_matching_close_bracket_outside_ticks(line, next)
                {
                    next = close_ref + 1;
                }
                out.push_str(code_span);
                i = next;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(crate) fn sanitize_scip_documentation(docs: &[String]) -> Option<String> {
    if docs.is_empty() {
        return None;
    }
    let analyzed: Vec<(&str, Option<String>)> = docs
        .iter()
        .filter(|d| !d.trim().is_empty())
        .map(|d| (d.as_str(), extract_fence_only_body(d)))
        .collect();
    if analyzed.is_empty() {
        return None;
    }

    let mut cleaned_parts: Vec<String> = Vec::new();
    let mut signature_fallbacks: Vec<String> = Vec::new();
    let mut inline_fence_fallbacks: Vec<String> = Vec::new();

    for (raw_entry, fence_only_body) in analyzed {
        if let Some(unwrapped) = fence_only_body {
            if !unwrapped.is_empty() {
                signature_fallbacks.push(unwrapped);
            }
            continue;
        }
        let mut in_fence: Option<(char, usize)> = None;
        let mut cur_fence_lines: Vec<String> = Vec::new();
        let mut pending_heading: Option<String> = None;
        let mut entry_lines: Vec<String> = Vec::new();

        for raw_line in raw_entry.lines() {
            let trimmed = raw_line.trim();
            if let Some((fc, flen)) = in_fence {
                if is_markdown_fence_closer(trimmed, fc, flen) {
                    in_fence = None;
                    if !cur_fence_lines.is_empty() {
                        inline_fence_fallbacks.push(cur_fence_lines.join(" "));
                        cur_fence_lines.clear();
                    }
                } else if !trimmed.is_empty() {
                    cur_fence_lines.push(trimmed.to_string());
                }
                continue;
            }
            if let Some((fc, flen)) = parse_markdown_fence_opener(trimmed) {
                pending_heading = None;
                in_fence = Some((fc, flen));
                cur_fence_lines.clear();
                continue;
            }
            if trimmed.is_empty() || is_markdown_link_ref_definition(trimmed) {
                continue;
            }
            let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
            if hashes > 0 && hashes <= 6 && trimmed.as_bytes().get(hashes) == Some(&b' ') {
                let heading = trimmed[hashes + 1..].trim();
                if !heading.is_empty() {
                    pending_heading = Some(unwrap_intradoc_links_outside_ticks(heading));
                }
                continue;
            }
            if let Some(heading) = pending_heading.take() {
                let formatted = if heading.ends_with([':', '.', '?', '!']) {
                    heading
                } else {
                    format!("{heading}:")
                };
                entry_lines.push(formatted);
            }
            let cleaned_line = unwrap_intradoc_links_outside_ticks(trimmed);
            if !cleaned_line.is_empty() {
                entry_lines.push(cleaned_line);
            }
        }
        if in_fence.is_some() && !cur_fence_lines.is_empty() {
            inline_fence_fallbacks.push(cur_fence_lines.join(" "));
        }
        if !entry_lines.is_empty() {
            cleaned_parts.push(entry_lines.join(" "));
        }
    }

    let combined = if !cleaned_parts.is_empty() {
        cleaned_parts.join("\n")
    } else if !signature_fallbacks.is_empty() {
        signature_fallbacks.join("\n")
    } else if !inline_fence_fallbacks.is_empty() {
        inline_fence_fallbacks.join("\n")
    } else {
        return None;
    };
    let collapsed = combined
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if !collapsed.chars().any(char::is_alphanumeric) {
        return None;
    }
    Some(truncate_utf8_bytes(&collapsed, 2048).to_string())
}

fn is_trailing_summary_connector(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            ',' | ';'
                | ':'
                | '.'
                | '('
                | '['
                | '-'
                | '\u{2014}'
                | '\u{2013}'
                | '/'
                | '\u{3001}'
                | '\u{3002}'
                | '\u{FF0C}'
                | '\u{FF1B}'
                | '\u{FF1A}'
        )
}

fn is_cjk_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3040..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF
    )
}

fn snap_clean_boundary(text: &str, limit: usize) -> Option<usize> {
    let mut end = limit.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    if text[end..].starts_with(char::is_whitespace) {
        return Some(end);
    }
    if let Some(ws) = text[..end].rfind(char::is_whitespace) {
        return Some(ws);
    }
    // Preserve CJK prose without ASCII spaces by snapping to the last CJK clause delimiter or
    // UTF-8 character boundary, while keeping unbroken ASCII/Latin identifiers dropped cleanly.
    if text[..end].chars().any(is_cjk_char) {
        if let Some((idx, _)) = text[..end]
            .char_indices()
            .rfind(|&(_, ch)| matches!(ch, '\u{3002}' | '\u{3001}' | '\u{FF0C}' | '\u{FF1B}' | '\u{FF1A}'))
            && idx > 0
        {
            return Some(idx);
        }
        if end > 0 {
            return Some(end);
        }
    }
    None
}

/// Truncate an already-whitespace-normalized summary to at most `raw_content_limit` raw UTF-8
/// bytes before appending `"..."` (or `raw_content_limit - 1` bytes before appending `` `... ``
/// when closing a leading inline code span), balancing inline backticks, parentheses, and
/// brackets and stripping dangling trailing connectors.
///
/// Always truncates (skipping any `<= max_bytes` pass-through) so callers budgeting post-escape
/// XML text length can pass an exact pre-computed raw byte cut without spurious drops when
/// trailing `<`, `>`, or `&` expand past the escaped limit.
pub fn truncate_symbol_summary_clean_at_limit(
    normalized: &str,
    raw_content_limit: usize,
) -> String {
    if raw_content_limit == 0 || !normalized.chars().any(char::is_alphanumeric) {
        return String::new();
    }
    let Some(ws_idx) = snap_clean_boundary(normalized, raw_content_limit) else {
        return String::new();
    };

    let mut open_tick: Option<usize> = None;
    let mut open_brackets: Vec<(usize, char)> = Vec::new();
    let mut prev_ch: Option<char> = None;
    for (idx, ch) in normalized[..ws_idx].char_indices() {
        if ch == '`' {
            if open_tick.is_some() {
                open_tick = None;
            } else {
                open_tick = Some(idx);
            }
            prev_ch = Some(ch);
            continue;
        }
        if open_tick.is_some() {
            prev_ch = Some(ch);
            continue;
        }
        match ch {
            '(' | '[' => open_brackets.push((idx, ch)),
            '<' if prev_ch.is_some_and(|p| p.is_alphanumeric() || matches!(p, ':' | '_')) => {
                open_brackets.push((idx, '<'));
            }
            ')' => {
                if open_brackets.last().is_some_and(|&(_, o)| o == '(') {
                    open_brackets.pop();
                }
            }
            ']' => {
                if open_brackets.last().is_some_and(|&(_, o)| o == '[') {
                    open_brackets.pop();
                }
            }
            '>' if !matches!(prev_ch, Some('-' | '='))
                && open_brackets.last().is_some_and(|&(_, o)| o == '<') =>
            {
                open_brackets.pop();
            }
            _ => {}
        }
        prev_ch = Some(ch);
    }

    let earliest_unclosed = match (open_tick, open_brackets.first().map(|&(pos, _)| pos)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };

    if let Some(unclosed_pos) = earliest_unclosed {
        let backed_up = if unclosed_pos == 0 {
            0
        } else if normalized[..unclosed_pos]
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace)
        {
            unclosed_pos
        } else if let Some(ws) = normalized[..unclosed_pos].rfind(char::is_whitespace) {
            ws
        } else if normalized[..unclosed_pos].chars().any(is_cjk_char) {
            unclosed_pos
        } else {
            0
        };
        let backed_trimmed = normalized[..backed_up].trim_end_matches(is_trailing_summary_connector);
        if !backed_trimmed.is_empty() && backed_trimmed.chars().any(char::is_alphanumeric) {
            return format!("{backed_trimmed}...");
        }
        if open_tick.is_some()
            && open_brackets.is_empty()
            && raw_content_limit >= 2
            && let Some(ws4) = snap_clean_boundary(normalized, raw_content_limit - 1)
        {
            let candidate = normalized[..ws4].trim_end_matches(is_trailing_summary_connector);
            let tick_count = candidate.bytes().filter(|&b| b == b'`').count();
            if tick_count % 2 == 1
                && !candidate.is_empty()
                && candidate.chars().any(char::is_alphanumeric)
            {
                return format!("{candidate}`...");
            }
        }
        return String::new();
    }

    let trimmed = normalized[..ws_idx].trim_end_matches(is_trailing_summary_connector);
    if trimmed.is_empty() || !trimmed.chars().any(char::is_alphanumeric) {
        return String::new();
    }
    format!("{trimmed}...")
}

/// Normalize whitespace and truncate a SCIP doc summary to at most `max_bytes` UTF-8 bytes on a
/// clean word boundary with `"..."`, balancing inline backticks, parentheses, and brackets and
/// stripping dangling trailing connectors so truncated prose never leaks unclosed Markdown spans
/// or malformed punctuation (`First sentence....`, `foo,...`, `(see...`).
///
/// Returns an empty string when no clean alphanumeric prefix exists within `max_bytes`.
pub fn truncate_symbol_summary_clean(raw: &str, max_bytes: usize) -> String {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if !normalized.chars().any(char::is_alphanumeric) {
        return String::new();
    }
    if normalized.len() <= max_bytes {
        return normalized;
    }
    if max_bytes <= 3 {
        return String::new();
    }
    truncate_symbol_summary_clean_at_limit(&normalized, max_bytes - 3)
}

/// `(symbol, raw_enclosing_range, normalized_4tuple_span)` for enclosing primary definitions.
pub(crate) type EnclosingDefSpan<'a> = (&'a str, &'a [i32], (i64, i64, i64, i64));

/// Select the tightest (innermost) enclosing primary definition containing `occ_range` without
/// self-attribution, preferring smallest span extent, latest start, callable kind, and
/// deterministic symbol ordering.
pub(crate) fn select_innermost_enclosing_def<'a>(
    enclosing_defs: &[EnclosingDefSpan<'a>],
    occ_symbol: &str,
    occ_range: &[i32],
    range_contains: impl Fn(&[i32], &[i32]) -> bool,
    is_callable: impl Fn(&str) -> bool,
) -> Option<&'a str> {
    enclosing_defs
        .iter()
        .filter(|&&(enc_sym, enc_range, _)| {
            enc_sym != occ_symbol && range_contains(enc_range, occ_range)
        })
        .max_by(|a, b| {
            let (asl, asc, ael, aec) = a.2;
            let (bsl, bsc, bel, bec) = b.2;
            let a_line_span = ael.saturating_sub(asl);
            let b_line_span = bel.saturating_sub(bsl);
            let a_col_span = if a_line_span == 0 {
                aec.saturating_sub(asc)
            } else {
                aec
            };
            let b_col_span = if b_line_span == 0 {
                bec.saturating_sub(bsc)
            } else {
                bec
            };
            let a_callable = is_callable(a.0);
            let b_callable = is_callable(b.0);
            (
                std::cmp::Reverse(a_line_span),
                std::cmp::Reverse(a_col_span),
                asl,
                asc,
                a_callable,
                a.0,
            )
                .cmp(&(
                    std::cmp::Reverse(b_line_span),
                    std::cmp::Reverse(b_col_span),
                    bsl,
                    bsc,
                    b_callable,
                    b.0,
                ))
        })
        .map(|&(enc_sym, _, _)| enc_sym)
}
