//! Scalar, flow-array, and YAML 1.2 block-scalar helpers for [`crate::yaml_lite`].

#![forbid(unsafe_code)]

use crate::yaml_lite::{
    MAX_YAML_DEPTH, YamlLine, check_yaml_depth, is_disallowed_yaml_control_byte,
    reject_disallowed_yaml_controls,
};
use serde_json::{Map, Number, Value};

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

pub(crate) fn clean_key(raw_key: &str) -> Result<String, String> {
    unquote_scalar_str(raw_key.trim())
}

pub(crate) fn unquote_scalar_str(s: &str) -> Result<String, String> {
    reject_disallowed_yaml_controls(s, "YAML scalar")?;
    let t = s.trim();
    if let Some(after_open) = t.strip_prefix('"') {
        let mut out = String::with_capacity(after_open.len());
        let mut chars = after_open.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '"' {
                closed = true;
                break;
            }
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
                    Some(' ') => out.push(' '),
                    Some(other) => {
                        return Err(format!(
                            "unsupported escape sequence `\\{other}` in YAML double-quoted scalar"
                        ));
                    }
                    None => {
                        return Err(
                            "unclosed double-quoted YAML scalar (dangling backslash)".to_string()
                        );
                    }
                }
            } else {
                out.push(c);
            }
        }
        if !closed {
            return Err("unclosed double-quoted YAML scalar".to_string());
        }
        if !chars.as_str().trim().is_empty() {
            return Err(format!(
                "unexpected trailing content after double-quoted YAML scalar: `{}`",
                chars.as_str().trim()
            ));
        }
        Ok(out)
    } else if let Some(after_open) = t.strip_prefix('\'') {
        let mut out = String::with_capacity(after_open.len());
        let mut chars = after_open.chars().peekable();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                    out.push('\'');
                } else {
                    closed = true;
                    break;
                }
            } else {
                out.push(c);
            }
        }
        if !closed {
            return Err("unclosed single-quoted YAML scalar".to_string());
        }
        let rest: String = chars.collect();
        if !rest.trim().is_empty() {
            return Err(format!(
                "unexpected trailing content after single-quoted YAML scalar: `{}`",
                rest.trim()
            ));
        }
        Ok(out)
    } else {
        Ok(t.to_string())
    }
}

pub(crate) fn parse_flow_array(s: &str, depth: usize) -> Result<Value, String> {
    check_yaml_depth(depth)?;
    let trimmed = s.trim();
    let Some(after_open) = trimmed.strip_prefix('[') else {
        return Err("invalid flow array".to_string());
    };
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut bracket_depth: usize = 1;
    let mut closed_at: Option<usize> = None;

    for (idx, ch) in after_open.char_indices() {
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
            if depth + bracket_depth > MAX_YAML_DEPTH {
                return Err(format!(
                    "YAML nesting depth exceeds maximum allowed depth ({MAX_YAML_DEPTH})"
                ));
            }
            cur.push(ch);
        } else if ch == ']' {
            bracket_depth = bracket_depth
                .checked_sub(1)
                .ok_or_else(|| "unmatched `]` in YAML flow array".to_string())?;
            if bracket_depth == 0 {
                closed_at = Some(idx);
                break;
            }
            cur.push(ch);
        } else if ch == ',' && bracket_depth == 1 {
            let elem = cur.trim();
            if !elem.starts_with('"')
                && !elem.starts_with('\'')
                && !elem.starts_with('[')
                && (elem.contains(": ") || elem.ends_with(':'))
            {
                return Err(format!(
                    "unsupported flow mapping inside YAML flow sequence: `{elem}`"
                ));
            }
            items.push(parse_scalar(elem, depth + 1)?);
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let Some(end_idx) = closed_at else {
        return Err("unclosed YAML flow array".to_string());
    };
    if in_double || in_single || bracket_depth != 0 {
        return Err("unclosed quote or bracket in YAML flow array".to_string());
    }
    let trailing = after_open[end_idx + 1..].trim();
    if !trailing.is_empty() {
        return Err(format!(
            "unexpected trailing content after YAML flow array: `{trailing}`"
        ));
    }
    let tail_elem = cur.trim();
    if !tail_elem.is_empty() {
        if !tail_elem.starts_with('"')
            && !tail_elem.starts_with('\'')
            && !tail_elem.starts_with('[')
            && (tail_elem.contains(": ") || tail_elem.ends_with(':'))
        {
            return Err(format!(
                "unsupported flow mapping inside YAML flow sequence: `{tail_elem}`"
            ));
        }
        items.push(parse_scalar(tail_elem, depth + 1)?);
    }
    Ok(Value::Array(items))
}

pub(crate) fn parse_scalar(raw: &str, depth: usize) -> Result<Value, String> {
    check_yaml_depth(depth)?;
    let t = raw.trim();
    if t.is_empty() || t == "null" || t == "~" || t == "Null" || t == "NULL" {
        return Ok(Value::Null);
    }
    if t.starts_with('{') {
        if t == "{}" {
            return Ok(Value::Object(Map::new()));
        }
        return Err(format!("unsupported or unclosed YAML flow mapping `{t}`"));
    }
    if t.starts_with('[') {
        return parse_flow_array(t, depth + 1);
    }
    if t.starts_with('"') || t.starts_with('\'') {
        return Ok(Value::String(unquote_scalar_str(t)?));
    }
    if matches!(
        t.as_bytes().first(),
        Some(b'&' | b'*' | b'!' | b'@' | b'`' | b'%' | b'|' | b'>')
    ) {
        return Err(format!(
            "unsupported unquoted YAML indicator scalar `{t}` (quote literal values)"
        ));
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

pub(crate) fn collect_block_scalar(
    lines: &[YamlLine],
    cursor: &mut usize,
    parent_indent: usize,
    indicator: &str,
) -> Result<String, String> {
    let folded = indicator.starts_with('>');
    let chomp: i8 = if indicator.ends_with('-') {
        -1
    } else if indicator.ends_with('+') {
        1
    } else {
        0
    };
    let mut entries: Vec<&YamlLine> = Vec::new();
    while *cursor < lines.len() {
        let l = &lines[*cursor];
        if !l.is_blank_in_block && l.indent <= parent_indent {
            break;
        }
        entries.push(l);
        *cursor += 1;
    }
    let last_non_blank = entries.iter().rposition(|l| !l.is_blank_in_block);
    let Some(last_idx) = last_non_blank else {
        return Ok(if chomp > 0 {
            "\n".repeat(entries.len())
        } else {
            String::new()
        });
    };
    let content = &entries[..=last_idx];
    let trailing_blanks = entries.len().saturating_sub(last_idx + 1);
    let base_indent = content
        .iter()
        .find(|l| !l.is_blank_in_block)
        .map(|l| l.indent)
        .unwrap_or(parent_indent + 1);

    let mut out = String::new();
    if !folded {
        for (idx, l) in content.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            if !l.is_blank_in_block {
                if l.indent < base_indent {
                    return Err(format!(
                        "invalid YAML block scalar indentation {} (expected >= {base_indent})",
                        l.indent
                    ));
                }
                let extra = l.indent - base_indent;
                for _ in 0..extra {
                    out.push(' ');
                }
                out.push_str(&l.raw_content);
            }
        }
    } else {
        let mut has_prev = false;
        let mut prev_more_indented = false;
        let mut pending_blanks = 0usize;
        for l in content {
            if l.is_blank_in_block {
                if !has_prev {
                    out.push('\n');
                } else {
                    pending_blanks += 1;
                }
                continue;
            }
            if l.indent < base_indent {
                return Err(format!(
                    "invalid YAML folded block scalar indentation {} (expected >= {base_indent})",
                    l.indent
                ));
            }
            let extra = l.indent - base_indent;
            let cur_more_indented = extra > 0;
            if has_prev {
                if pending_blanks > 0 {
                    let nl_count = if prev_more_indented || cur_more_indented {
                        pending_blanks + 1
                    } else {
                        pending_blanks
                    };
                    for _ in 0..nl_count {
                        out.push('\n');
                    }
                    pending_blanks = 0;
                } else if prev_more_indented || cur_more_indented {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            for _ in 0..extra {
                out.push(' ');
            }
            out.push_str(&l.raw_content);
            has_prev = true;
            prev_more_indented = cur_more_indented;
        }
    }

    if chomp == 0 {
        out.push('\n');
    } else if chomp > 0 {
        out.push('\n');
        for _ in 0..trailing_blanks {
            out.push('\n');
        }
    }
    Ok(out)
}
