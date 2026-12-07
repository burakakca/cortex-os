//! Lightweight, zero-unsafe, bounded YAML-1.2 subset parser & emitter (`< 50 KB`)
//! converting block mappings, block sequences (`- key: val` and `- scalar`), inline
//! flow arrays (`[a, b]`), multiline `|` / `>` scalars, and scalars directly into
//! [`serde_json::Value`] for typed `serde` deserialization without external C/YAML crates.

use serde::de::DeserializeOwned;
use serde_json::{Map, Number, Value};

/// Maximum permitted YAML nesting depth (flow arrays + block structures) to prevent stack overflow.
pub const MAX_YAML_DEPTH: usize = 32;
/// Maximum permitted YAML document size in bytes (`1 MiB`).
pub const MAX_YAML_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
struct YamlLine {
    indent: usize,
    text: String,
    raw_content: String,
}

/// Strip unquoted `#` comments from a single YAML line while preserving `#` inside `"..."` or `'...'`.
fn strip_yaml_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in raw.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '#'
            && (idx == 0 || bytes[idx - 1].is_ascii_whitespace())
        {
            return &raw[..idx];
        }
    }
    raw
}

/// Split `key: value` at the first unquoted `:` followed by whitespace or end-of-line.
fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == ':' {
            let after = &line[idx + 1..];
            if after.is_empty() || after.starts_with(char::is_whitespace) {
                return Some((&line[..idx], after.trim()));
            }
        }
    }
    None
}

/// Returns `true` when `b` is a disallowed YAML/frontmatter ASCII control byte
/// (`0x00..=0x1F` other than `\n`, `\r`, `\t`, plus `0x7F` DEL).
#[inline]
pub fn is_disallowed_yaml_control_byte(b: u8) -> bool {
    (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) || b == 0x7f
}

/// Reject literal NUL (`0x00`) and disallowed ASCII control bytes (`< 0x20` other than
/// `\n`, `\r`, `\t`, plus `0x7F` DEL) fail-closed.
pub fn reject_disallowed_yaml_controls(input: &str, context: &str) -> Result<(), String> {
    if let Some(b) = input.bytes().find(|&b| is_disallowed_yaml_control_byte(b)) {
        return Err(format!("disallowed control byte 0x{b:02x} in {context}"));
    }
    Ok(())
}

/// Reject any ASCII control byte (`0x00..=0x1F`, including `\0`, `\r`, `\n`, `\t`, plus `0x7F` DEL)
/// in single-line frontmatter identifiers (`uid`, `path_globs`, `risk_tags`, `supersedes`).
pub fn reject_single_line_control_chars(value: &str, field: &str) -> Result<(), String> {
    if let Some(b) = value.bytes().find(|&b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "disallowed control byte 0x{b:02x} in frontmatter `{field}`"
        ));
    }
    Ok(())
}

/// Validate multiple single-line frontmatter list fields against ASCII control characters.
pub fn validate_single_line_fields(fields: &[(&str, &[String])]) -> Result<(), String> {
    for &(field, values) in fields {
        for val in values {
            reject_single_line_control_chars(val, field)?;
        }
    }
    Ok(())
}

/// Format a canonical inline YAML header line (`<key>: ["a", "b"]`), deduplicating values
/// (case-insensitively when `case_insensitive` is `true`) and skipping blank entries.
pub fn format_canonical_inline_yaml_list_header(
    key: &str,
    values: &[String],
    case_insensitive: bool,
) -> Option<String> {
    let mut clean: Vec<String> = Vec::new();
    for raw in values {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        let dup = if case_insensitive {
            clean.iter().any(|existing| existing.eq_ignore_ascii_case(t))
        } else {
            clean.iter().any(|existing| existing == t)
        };
        if !dup {
            clean.push(t.to_string());
        }
    }
    if clean.is_empty() {
        return None;
    }
    let items: Vec<String> = clean.iter().map(|v| yaml_quote_string(v)).collect();
    Some(format!("{key}: [{}]", items.join(", ")))
}

fn parse_hex_escape(chars: &mut std::str::Chars<'_>, digits: usize) -> Result<u32, String> {
    let mut val: u32 = 0;
    for _ in 0..digits {
        let ch = chars
            .next()
            .ok_or_else(|| format!("truncated {digits}-digit hex escape in YAML scalar"))?;
        let d = ch
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex escape character `{ch}` in YAML scalar"))?;
        val = (val << 4) | d;
    }
    Ok(val)
}

fn clean_key(raw_key: &str) -> Result<String, String> {
    unquote_scalar_str(raw_key.trim())
}

fn unquote_scalar_str(s: &str) -> Result<String, String> {
    reject_disallowed_yaml_controls(s, "YAML scalar")?;
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('0') => {
                        return Err(
                            "disallowed NUL escape `\\0` in YAML double-quoted scalar".to_string()
                        );
                    }
                    Some('a' | 'b' | 'v' | 'f' | 'e') => {
                        return Err(
                            "disallowed ASCII control escape in YAML double-quoted scalar"
                                .to_string(),
                        );
                    }
                    Some('x') => {
                        let code = parse_hex_escape(&mut chars, 2)?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            format!("invalid \\x escape 0x{code:02x} in YAML scalar")
                        })?;
                        if code < 0x80 && is_disallowed_yaml_control_byte(code as u8) {
                            return Err(format!(
                                "disallowed control escape \\x{code:02x} in YAML scalar"
                            ));
                        }
                        out.push(ch);
                    }
                    Some('u') => {
                        let code = parse_hex_escape(&mut chars, 4)?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            format!("invalid \\u escape 0x{code:04x} in YAML scalar")
                        })?;
                        if code < 0x80 && is_disallowed_yaml_control_byte(code as u8) {
                            return Err(format!(
                                "disallowed control escape \\u{code:04x} in YAML scalar"
                            ));
                        }
                        out.push(ch);
                    }
                    Some('U') => {
                        let code = parse_hex_escape(&mut chars, 8)?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            format!("invalid \\U escape 0x{code:08x} in YAML scalar")
                        })?;
                        if code < 0x80 && is_disallowed_yaml_control_byte(code as u8) {
                            return Err(format!(
                                "disallowed control escape \\U{code:08x} in YAML scalar"
                            ));
                        }
                        out.push(ch);
                    }
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        Ok(t[1..t.len() - 1].replace("''", "'"))
    } else {
        Ok(t.to_string())
    }
}

fn check_yaml_depth(depth: usize) -> Result<(), String> {
    if depth >= MAX_YAML_DEPTH {
        return Err(format!(
            "YAML nesting depth exceeds maximum allowed depth ({MAX_YAML_DEPTH})"
        ));
    }
    Ok(())
}

fn parse_flow_array(s: &str, depth: usize) -> Result<Value, String> {
    check_yaml_depth(depth)?;
    let inner = s
        .trim()
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .ok_or_else(|| "invalid flow array".to_string())?
        .trim();
    if inner.is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut bracket_depth: usize = 0;
    for ch in inner.chars() {
        if in_double {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
            cur.push(ch);
        } else if ch == '\'' {
            in_single = true;
            cur.push(ch);
        } else if ch == '[' {
            bracket_depth = bracket_depth.saturating_add(1);
            if depth + 1 + bracket_depth > MAX_YAML_DEPTH {
                return Err(format!(
                    "YAML nesting depth exceeds maximum allowed depth ({MAX_YAML_DEPTH})"
                ));
            }
            cur.push(ch);
        } else if ch == ']' {
            bracket_depth = bracket_depth.saturating_sub(1);
            cur.push(ch);
        } else if ch == ',' && bracket_depth == 0 {
            items.push(parse_scalar(cur.trim(), depth + 1)?);
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        items.push(parse_scalar(cur.trim(), depth + 1)?);
    }
    Ok(Value::Array(items))
}

fn parse_scalar(raw: &str, depth: usize) -> Result<Value, String> {
    check_yaml_depth(depth)?;
    let t = raw.trim();
    if t.is_empty() || t == "null" || t == "~" || t == "Null" || t == "NULL" {
        return Ok(Value::Null);
    }
    if t == "{}" {
        return Ok(Value::Object(Map::new()));
    }
    if t.starts_with('[') && t.ends_with(']') {
        return parse_flow_array(t, depth + 1);
    }
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        return Ok(Value::String(unquote_scalar_str(t)?));
    }
    if t == "true" || t == "True" || t == "TRUE" {
        return Ok(Value::Bool(true));
    }
    if t == "false" || t == "False" || t == "FALSE" {
        return Ok(Value::Bool(false));
    }
    if let Ok(i) = t.parse::<i64>() {
        return Ok(Value::Number(Number::from(i)));
    }
    if let Ok(u) = t.parse::<u64>() {
        return Ok(Value::Number(Number::from(u)));
    }
    if let Ok(f) = t.parse::<f64>()
        && f.is_finite()
        && let Some(n) = Number::from_f64(f)
    {
        return Ok(Value::Number(n));
    }
    Ok(Value::String(t.to_string()))
}

fn is_block_scalar_indicator(raw_v: &str) -> bool {
    matches!(raw_v, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn preprocess_lines(input: &str) -> Vec<YamlLine> {
    let mut out = Vec::new();
    let mut in_block_parent_indent: Option<usize> = None;

    for raw_line in input.lines() {
        let line_no_cr = raw_line.trim_end_matches('\r');
        let indent = line_no_cr.chars().take_while(|&c| c == ' ').count();
        let raw_after_indent = &line_no_cr[indent..];

        if let Some(parent_indent) = in_block_parent_indent {
            if line_no_cr.trim().is_empty() {
                continue;
            }
            if indent > parent_indent {
                // Inside a `|` / `>` block scalar: preserve lines verbatim (including indented
                // `---`, `...`, and `# ...` text) without triggering document markers or comments.
                out.push(YamlLine {
                    indent,
                    text: raw_after_indent.to_string(),
                    raw_content: raw_after_indent.to_string(),
                });
                continue;
            }
            in_block_parent_indent = None;
        }

        let trimmed_ws = line_no_cr.trim();
        if indent == 0 && trimmed_ws == "---" {
            if out.is_empty() {
                continue;
            } else {
                break;
            }
        }
        if indent == 0 && trimmed_ws == "..." {
            break;
        }
        let without_comment = strip_yaml_comment(line_no_cr).trim_end();
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("- ") {
            if let Some((_, raw_v)) = split_key_value(rest.trim())
                && is_block_scalar_indicator(raw_v)
            {
                in_block_parent_indent = Some(indent + 2);
            }
        } else if let Some((_, raw_v)) = split_key_value(trimmed)
            && is_block_scalar_indicator(raw_v)
        {
            in_block_parent_indent = Some(indent);
        }

        out.push(YamlLine {
            indent,
            text: trimmed.to_string(),
            raw_content: raw_after_indent.to_string(),
        });
    }
    out
}

fn collect_block_scalar(lines: &[YamlLine], cursor: &mut usize, parent_indent: usize, folded: bool) -> String {
    let mut parts = Vec::new();
    let mut base_indent: Option<usize> = None;
    while *cursor < lines.len() {
        let l = &lines[*cursor];
        if l.indent <= parent_indent {
            break;
        }
        let b = *base_indent.get_or_insert(l.indent);
        let extra_spaces = l.indent.saturating_sub(b);
        let mut line_str = " ".repeat(extra_spaces);
        line_str.push_str(&l.raw_content);
        parts.push(line_str);
        *cursor += 1;
    }
    if folded {
        parts.join(" ")
    } else {
        parts.join("\n")
    }
}

fn parse_node(
    lines: &[YamlLine],
    cursor: &mut usize,
    min_indent: usize,
    depth: usize,
) -> Result<Value, String> {
    check_yaml_depth(depth)?;
    if *cursor >= lines.len() {
        return Ok(Value::Object(Map::new()));
    }
    let first = &lines[*cursor];
    if first.indent < min_indent {
        return Ok(Value::Null);
    }
    if first.text == "-" || first.text.starts_with("- ") {
        parse_sequence(lines, cursor, first.indent, depth + 1)
    } else {
        parse_mapping(lines, cursor, first.indent, depth + 1)
    }
}

fn parse_sequence(
    lines: &[YamlLine],
    cursor: &mut usize,
    seq_indent: usize,
    depth: usize,
) -> Result<Value, String> {
    check_yaml_depth(depth)?;
    let mut arr = Vec::new();
    while *cursor < lines.len() {
        let line = &lines[*cursor];
        if line.indent < seq_indent {
            break;
        }
        if line.indent > seq_indent {
            return Err(format!("unexpected indentation {} in sequence (expected {})", line.indent, seq_indent));
        }
        if line.text == "-" {
            *cursor += 1;
            if *cursor < lines.len() && lines[*cursor].indent > seq_indent {
                arr.push(parse_node(lines, cursor, seq_indent + 1, depth + 1)?);
            } else {
                arr.push(Value::Null);
            }
            continue;
        }
        let Some(rest) = line.text.strip_prefix("- ") else {
            break;
        };
        let rest_trimmed = rest.trim();
        let item_prop_indent = line.indent + 2;

        if let Some((raw_k, raw_v)) = split_key_value(rest_trimmed) {
            let mut obj = Map::new();
            let k = clean_key(raw_k)?;
            *cursor += 1;
            let v = if raw_v.is_empty() {
                if *cursor < lines.len()
                    && (lines[*cursor].indent > item_prop_indent
                        || (lines[*cursor].indent == item_prop_indent
                            && (lines[*cursor].text == "-"
                                || lines[*cursor].text.starts_with("- "))))
                {
                    let child_min = if lines[*cursor].indent == item_prop_indent {
                        item_prop_indent
                    } else {
                        item_prop_indent + 1
                    };
                    parse_node(lines, cursor, child_min, depth + 1)?
                } else {
                    Value::Null
                }
            } else if raw_v == "|" || raw_v == "|-" || raw_v == "|+" {
                Value::String(collect_block_scalar(lines, cursor, item_prop_indent, false))
            } else if raw_v == ">" || raw_v == ">-" || raw_v == ">+" {
                Value::String(collect_block_scalar(lines, cursor, item_prop_indent, true))
            } else {
                parse_scalar(raw_v, depth + 1)?
            };
            obj.insert(k, v);

            // Parse sibling keys belonging to the same sequence mapping item (`indent >= item_prop_indent`).
            if *cursor < lines.len() && lines[*cursor].indent >= item_prop_indent {
                let sibling_indent = lines[*cursor].indent;
                if !lines[*cursor].text.starts_with("- ") && lines[*cursor].text != "-" {
                    let extra = parse_mapping(lines, cursor, sibling_indent, depth + 1)?;
                    if let Value::Object(extra_map) = extra {
                        for (ek, ev) in extra_map {
                            if obj.contains_key(&ek) {
                                return Err(format!("duplicate YAML mapping key `{ek}`"));
                            }
                            obj.insert(ek, ev);
                        }
                    }
                }
            }
            arr.push(Value::Object(obj));
        } else {
            *cursor += 1;
            arr.push(parse_scalar(rest_trimmed, depth + 1)?);
        }
    }
    Ok(Value::Array(arr))
}

fn parse_mapping(
    lines: &[YamlLine],
    cursor: &mut usize,
    map_indent: usize,
    depth: usize,
) -> Result<Value, String> {
    check_yaml_depth(depth)?;
    let mut map = Map::new();
    while *cursor < lines.len() {
        let line = &lines[*cursor];
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent {
            return Err(format!(
                "unexpected indentation {} in mapping (expected {}): {}",
                line.indent, map_indent, line.text
            ));
        }
        if line.text == "-" || line.text.starts_with("- ") {
            break;
        }
        let Some((raw_k, raw_v)) = split_key_value(&line.text) else {
            return Err(format!("expected `key: value` mapping entry, got `{}`", line.text));
        };
        let key = clean_key(raw_k)?;
        if map.contains_key(&key) {
            return Err(format!("duplicate YAML mapping key `{key}`"));
        }
        *cursor += 1;

        let val = if raw_v.is_empty() {
            if *cursor < lines.len()
                && (lines[*cursor].indent > map_indent
                    || (lines[*cursor].indent == map_indent
                        && (lines[*cursor].text == "-" || lines[*cursor].text.starts_with("- "))))
            {
                let child_min = if lines[*cursor].indent == map_indent {
                    map_indent
                } else {
                    map_indent + 1
                };
                parse_node(lines, cursor, child_min, depth + 1)?
            } else {
                Value::Null
            }
        } else if raw_v == "|" || raw_v == "|-" || raw_v == "|+" {
            Value::String(collect_block_scalar(lines, cursor, map_indent, false))
        } else if raw_v == ">" || raw_v == ">-" || raw_v == ">+" {
            Value::String(collect_block_scalar(lines, cursor, map_indent, true))
        } else {
            parse_scalar(raw_v, depth + 1)?
        };
        map.insert(key, val);
    }
    Ok(Value::Object(map))
}

/// Parse a YAML string into [`serde_json::Value`].
pub fn parse_yaml_to_json_value(yaml: &str) -> Result<Value, String> {
    if yaml.len() > MAX_YAML_BYTES {
        return Err(format!(
            "YAML input size {} bytes exceeds maximum allowed ({MAX_YAML_BYTES} bytes)",
            yaml.len()
        ));
    }
    reject_disallowed_yaml_controls(yaml, "YAML input")?;
    let lines = preprocess_lines(yaml);
    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut cursor = 0usize;
    let val = parse_node(&lines, &mut cursor, 0, 0)?;
    if cursor < lines.len() {
        return Err(format!(
            "unexpected trailing YAML content at indent {}: `{}`",
            lines[cursor].indent, lines[cursor].text
        ));
    }
    Ok(val)
}

/// Deserialize a typed struct `T` from a YAML string.
pub fn from_yaml_str<T: DeserializeOwned>(yaml: &str) -> Result<T, String> {
    let val = parse_yaml_to_json_value(yaml)?;
    serde_json::from_value(val).map_err(|e| format!("YAML schema validation error: {e}"))
}

/// Quote & escape a YAML string literal cleanly using double quotes.
pub fn yaml_quote_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_lite_accepts_bounded_nested_structures_and_rejects_deep_or_oversized_inputs() {
        let valid = "pack_id: ok\ntags: [[alpha, beta], gamma]\nnested:\n  child:\n    - item1\n    - item2\n";
        let val = parse_yaml_to_json_value(valid).expect("bounded YAML should parse");
        assert_eq!(val["pack_id"], "ok");
        assert_eq!(val["tags"][0][0], "alpha");
        assert_eq!(val["tags"][0][1], "beta");
        assert_eq!(val["tags"][1], "gamma");

        // Deeply nested flow array (10,000 brackets) must return Err without overflowing stack.
        let deep_flow = format!(
            "pack_id: dos\ntags: {}1{}\n",
            "[".repeat(10_000),
            "]".repeat(10_000)
        );
        let err_flow = parse_yaml_to_json_value(&deep_flow).expect_err("deep flow array must fail");
        assert!(err_flow.contains("depth"), "unexpected error: {err_flow}");

        // Deeply nested block mapping exceeding MAX_YAML_DEPTH must fail cleanly.
        let mut deep_block = String::new();
        for lvl in 0..40 {
            deep_block.push_str(&"  ".repeat(lvl));
            deep_block.push_str(&format!("k{lvl}:\n"));
        }
        deep_block.push_str(&"  ".repeat(40));
        deep_block.push_str("leaf: 1\n");
        let err_block =
            parse_yaml_to_json_value(&deep_block).expect_err("deep block mapping must fail");
        assert!(err_block.contains("depth"), "unexpected error: {err_block}");

        // Oversized YAML document (> MAX_YAML_BYTES) must fail before parsing.
        let huge = format!("key: \"{}\"\n", "a".repeat(MAX_YAML_BYTES + 16));
        let err_size = parse_yaml_to_json_value(&huge).expect_err("oversized YAML must fail");
        assert!(err_size.contains("size"), "unexpected error: {err_size}");
    }

    #[test]
    fn yaml_lite_preserves_document_markers_inside_block_scalars_and_honors_top_level_markers() {
        let doc = "\
---
title: Block Marker Preservation
body: |
  first line
  ---
  middle line
  ...
  # literal hash inside block scalar
folded: >-
  alpha
  ---
  beta
items:
  - name: item1
    notes: |-
      note1
      ---
      note2
      ...
    ok: true
after: intact
---
second_doc_key: must_not_leak
";
        let val = parse_yaml_to_json_value(doc).expect("block scalar markers must parse");
        assert_eq!(val["title"], "Block Marker Preservation");
        assert_eq!(
            val["body"],
            "first line\n---\nmiddle line\n...\n# literal hash inside block scalar"
        );
        assert_eq!(val["folded"], "alpha --- beta");
        assert_eq!(val["items"][0]["name"], "item1");
        assert_eq!(val["items"][0]["notes"], "note1\n---\nnote2\n...");
        assert_eq!(val["items"][0]["ok"], true);
        assert_eq!(val["after"], "intact");
        assert!(val.get("second_doc_key").is_none());

        // Top-level `...` immediately after a block scalar still ends the document cleanly.
        let ended_with_dots = "body: |\n  inside\n  ...\n...\ntrailing: ignored\n";
        let v2 = parse_yaml_to_json_value(ended_with_dots).expect("top-level ... terminates");
        assert_eq!(v2["body"], "inside\n...");
        assert!(v2.get("trailing").is_none());
    }

    #[test]
    fn yaml_lite_rejects_trailing_unparsed_non_blank_lines() {
        // Dedented trailing mapping entry after indented root mapping.
        let dedented = "  first: 1\nsecond: 2\n";
        let err1 = parse_yaml_to_json_value(dedented)
            .expect_err("dedented trailing content must return parse error");
        assert!(err1.contains("trailing"), "unexpected error: {err1}");

        // Sequence item following top-level mapping at same indent.
        let mixed_seq = "key: value\n- stray_item\n";
        let err2 = parse_yaml_to_json_value(mixed_seq)
            .expect_err("trailing sequence after mapping must fail");
        assert!(err2.contains("trailing"), "unexpected error: {err2}");

        // Mapping entry following top-level sequence at same indent.
        let mixed_map = "- a\n- b\nstray_key: val\n";
        let err3 = parse_yaml_to_json_value(mixed_map)
            .expect_err("trailing mapping after sequence must fail");
        assert!(err3.contains("trailing"), "unexpected error: {err3}");
    }

    #[test]
    fn yaml_lite_accepts_yaml12_indentless_block_sequences_under_mapping_keys() {
        // Matches canonical output emitted by `serde_yaml::to_string` during ADR normalization.
        let doc = "\
uid: ADR-PACK-SQL-001
risk_tags:
- security
- sql-injection
sensitivity: shareable
nested:
  items:
  - alpha
  - beta
";
        let val = parse_yaml_to_json_value(doc).expect("indentless block sequences must parse");
        assert_eq!(val["uid"], "ADR-PACK-SQL-001");
        assert_eq!(
            val["risk_tags"],
            serde_json::json!(["security", "sql-injection"])
        );
        assert_eq!(val["sensitivity"], "shareable");
        assert_eq!(val["nested"]["items"], serde_json::json!(["alpha", "beta"]));
    }
}
