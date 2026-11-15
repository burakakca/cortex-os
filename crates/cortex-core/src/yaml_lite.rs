//! Lightweight, zero-unsafe, bounded YAML-1.2 subset parser & emitter (`< 50 KB`)
//! converting block mappings, block sequences (`- key: val` and `- scalar`), inline
//! flow arrays (`[a, b]`), multiline `|` / `>` scalars, and scalars directly into
//! [`serde_json::Value`] for typed `serde` deserialization without external C/YAML crates.

use serde::de::DeserializeOwned;
use serde_json::{Map, Number, Value};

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
        } else if ch == '#' {
            if idx == 0 || bytes[idx - 1].is_ascii_whitespace() {
                return &raw[..idx];
            }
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

fn clean_key(raw_key: &str) -> String {
    unquote_scalar_str(raw_key.trim())
}

fn unquote_scalar_str(s: &str) -> String {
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
        out
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].replace("''", "'")
    } else {
        t.to_string()
    }
}

fn parse_flow_array(s: &str) -> Result<Value, String> {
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
        } else if ch == ',' {
            items.push(parse_scalar(cur.trim())?);
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        items.push(parse_scalar(cur.trim())?);
    }
    Ok(Value::Array(items))
}

fn parse_scalar(raw: &str) -> Result<Value, String> {
    let t = raw.trim();
    if t.is_empty() || t == "null" || t == "~" || t == "Null" || t == "NULL" {
        return Ok(Value::Null);
    }
    if t == "{}" {
        return Ok(Value::Object(Map::new()));
    }
    if t.starts_with('[') && t.ends_with(']') {
        return parse_flow_array(t);
    }
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        return Ok(Value::String(unquote_scalar_str(t)));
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
    if let Ok(f) = t.parse::<f64>() {
        if f.is_finite() {
            if let Some(n) = Number::from_f64(f) {
                return Ok(Value::Number(n));
            }
        }
    }
    Ok(Value::String(t.to_string()))
}

fn preprocess_lines(input: &str) -> Vec<YamlLine> {
    let mut out = Vec::new();
    for raw_line in input.lines() {
        let trimmed_ws = raw_line.trim();
        if trimmed_ws == "---" {
            if out.is_empty() {
                continue;
            } else {
                break;
            }
        }
        if trimmed_ws == "..." {
            break;
        }
        let indent = raw_line.chars().take_while(|&c| c == ' ').count();
        let raw_after_indent = &raw_line[indent..];
        let without_comment = strip_yaml_comment(raw_line).trim_end();
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(YamlLine {
            indent,
            text: trimmed.to_string(),
            raw_content: raw_after_indent.trim_end_matches('\r').to_string(),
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

fn parse_node(lines: &[YamlLine], cursor: &mut usize, min_indent: usize) -> Result<Value, String> {
    if *cursor >= lines.len() {
        return Ok(Value::Object(Map::new()));
    }
    let first = &lines[*cursor];
    if first.indent < min_indent {
        return Ok(Value::Null);
    }
    if first.text == "-" || first.text.starts_with("- ") {
        parse_sequence(lines, cursor, first.indent)
    } else {
        parse_mapping(lines, cursor, first.indent)
    }
}

fn parse_sequence(lines: &[YamlLine], cursor: &mut usize, seq_indent: usize) -> Result<Value, String> {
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
                arr.push(parse_node(lines, cursor, seq_indent + 1)?);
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
            let k = clean_key(raw_k);
            *cursor += 1;
            let v = if raw_v.is_empty() {
                if *cursor < lines.len() && lines[*cursor].indent > item_prop_indent {
                    parse_node(lines, cursor, item_prop_indent + 1)?
                } else {
                    Value::Null
                }
            } else if raw_v == "|" || raw_v == "|-" {
                Value::String(collect_block_scalar(lines, cursor, item_prop_indent, false))
            } else if raw_v == ">" || raw_v == ">-" {
                Value::String(collect_block_scalar(lines, cursor, item_prop_indent, true))
            } else {
                parse_scalar(raw_v)?
            };
            obj.insert(k, v);

            // Parse sibling keys belonging to the same sequence mapping item (`indent >= item_prop_indent`).
            if *cursor < lines.len() && lines[*cursor].indent >= item_prop_indent {
                let sibling_indent = lines[*cursor].indent;
                if !lines[*cursor].text.starts_with("- ") && lines[*cursor].text != "-" {
                    let extra = parse_mapping(lines, cursor, sibling_indent)?;
                    if let Value::Object(extra_map) = extra {
                        for (ek, ev) in extra_map {
                            obj.insert(ek, ev);
                        }
                    }
                }
            }
            arr.push(Value::Object(obj));
        } else {
            *cursor += 1;
            arr.push(parse_scalar(rest_trimmed)?);
        }
    }
    Ok(Value::Array(arr))
}

fn parse_mapping(lines: &[YamlLine], cursor: &mut usize, map_indent: usize) -> Result<Value, String> {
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
        let key = clean_key(raw_k);
        *cursor += 1;

        let val = if raw_v.is_empty() {
            if *cursor < lines.len() && lines[*cursor].indent > map_indent {
                parse_node(lines, cursor, map_indent + 1)?
            } else {
                Value::Null
            }
        } else if raw_v == "|" || raw_v == "|-" {
            Value::String(collect_block_scalar(lines, cursor, map_indent, false))
        } else if raw_v == ">" || raw_v == ">-" {
            Value::String(collect_block_scalar(lines, cursor, map_indent, true))
        } else {
            parse_scalar(raw_v)?
        };
        map.insert(key, val);
    }
    Ok(Value::Object(map))
}

/// Parse a YAML string into [`serde_json::Value`].
pub fn parse_yaml_to_json_value(yaml: &str) -> Result<Value, String> {
    let lines = preprocess_lines(yaml);
    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut cursor = 0usize;
    let val = parse_node(&lines, &mut cursor, 0)?;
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
