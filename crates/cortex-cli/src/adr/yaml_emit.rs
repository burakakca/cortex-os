//! Deterministic YAML frontmatter serializer strictly compatible with both
//! `cortex_core::yaml_lite` and standard YAML 1.2 parsers.

#![forbid(unsafe_code)]

use std::io;

fn yaml_quote_str(s: &str) -> String {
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

fn is_plain_yaml_safe(s: &str) -> bool {
    if s.is_empty() || s.trim() != s {
        return false;
    }
    if s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\n' | '\r'
                    | '\t'
                    | '"'
                    | '\''
                    | '\\'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '*'
                    | '?'
                    | '#'
                    | '&'
                    | '!'
                    | '|'
                    | '>'
                    | '%'
                    | '`'
                    | ','
            )
    }) {
        return false;
    }
    if s.starts_with(['-', ':', '@']) || s.contains(": ") || s.ends_with(':') {
        return false;
    }
    let low = s.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off"
    ) {
        return false;
    }
    if s.parse::<i64>().is_ok() || s.parse::<u64>().is_ok() || s.parse::<f64>().is_ok() {
        return false;
    }
    true
}

fn format_yaml_key(val: &serde_yaml::Value) -> io::Result<String> {
    match val {
        serde_yaml::Value::String(s) => {
            if is_plain_yaml_safe(s) {
                Ok(s.clone())
            } else {
                Ok(yaml_quote_str(s))
            }
        }
        serde_yaml::Value::Number(n) => Ok(n.to_string()),
        serde_yaml::Value::Bool(b) => Ok(b.to_string()),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported non-scalar YAML frontmatter key: {other:?}"),
        )),
    }
}

fn emit_yaml_inline_scalar(
    out: &mut String,
    val: &serde_yaml::Value,
    block_indent: usize,
    allow_block_scalar: bool,
) -> io::Result<()> {
    match val {
        serde_yaml::Value::Null => out.push_str("null\n"),
        serde_yaml::Value::Bool(b) => {
            out.push_str(if *b { "true\n" } else { "false\n" });
        }
        serde_yaml::Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push('\n');
        }
        serde_yaml::Value::String(s) => {
            if s.contains('\n') && allow_block_scalar {
                out.push_str("|-\n");
                let pad = " ".repeat(block_indent);
                for line in s.trim_end_matches('\n').split('\n') {
                    out.push_str(&pad);
                    out.push_str(line.trim_end_matches('\r'));
                    out.push('\n');
                }
            } else if is_plain_yaml_safe(s) {
                out.push_str(s);
                out.push('\n');
            } else {
                out.push_str(&yaml_quote_str(s));
                out.push('\n');
            }
        }
        serde_yaml::Value::Sequence(seq) if seq.is_empty() => out.push_str("[]\n"),
        serde_yaml::Value::Mapping(m) if m.is_empty() => out.push_str("{}\n"),
        serde_yaml::Value::Tagged(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "YAML tags are forbidden in ADR frontmatter",
            ));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected scalar YAML value",
            ));
        }
    }
    Ok(())
}

fn emit_yaml_kv(
    out: &mut String,
    key: &serde_yaml::Value,
    val: &serde_yaml::Value,
    prefix: &str,
    val_indent: usize,
) -> io::Result<()> {
    let k = format_yaml_key(key)?;
    match val {
        serde_yaml::Value::Sequence(seq) if !seq.is_empty() => {
            out.push_str(prefix);
            out.push_str(&k);
            out.push_str(":\n");
            emit_yaml_sequence(out, seq, val_indent + 2)?;
        }
        serde_yaml::Value::Mapping(m) if !m.is_empty() => {
            out.push_str(prefix);
            out.push_str(&k);
            out.push_str(":\n");
            emit_yaml_mapping(out, m, val_indent + 2)?;
        }
        serde_yaml::Value::Tagged(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "YAML tags are forbidden in ADR frontmatter",
            ));
        }
        scalar => {
            out.push_str(prefix);
            out.push_str(&k);
            out.push_str(": ");
            emit_yaml_inline_scalar(out, scalar, val_indent + 2, true)?;
        }
    }
    Ok(())
}

fn emit_yaml_sequence(
    out: &mut String,
    seq: &[serde_yaml::Value],
    seq_indent: usize,
) -> io::Result<()> {
    let item_prefix = format!("{}- ", " ".repeat(seq_indent));
    let prop_indent = seq_indent + 2;
    let prop_prefix = " ".repeat(prop_indent);
    for item in seq {
        match item {
            serde_yaml::Value::Mapping(m) if !m.is_empty() => {
                for (idx, (k, v)) in m.iter().enumerate() {
                    let pfx = if idx == 0 {
                        item_prefix.as_str()
                    } else {
                        prop_prefix.as_str()
                    };
                    emit_yaml_kv(out, k, v, pfx, prop_indent)?;
                }
            }
            serde_yaml::Value::Sequence(nested) if !nested.is_empty() => {
                out.push_str(&" ".repeat(seq_indent));
                out.push_str("-\n");
                emit_yaml_sequence(out, nested, prop_indent)?;
            }
            serde_yaml::Value::Tagged(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "YAML tags are forbidden in ADR frontmatter",
                ));
            }
            scalar => {
                out.push_str(&item_prefix);
                emit_yaml_inline_scalar(out, scalar, prop_indent, false)?;
            }
        }
    }
    Ok(())
}

fn emit_yaml_mapping(out: &mut String, map: &serde_yaml::Mapping, indent: usize) -> io::Result<()> {
    let prefix = " ".repeat(indent);
    for (k, v) in map {
        emit_yaml_kv(out, k, v, &prefix, indent)?;
    }
    Ok(())
}

/// Serialize a frontmatter mapping into deterministic YAML strictly compatible with both
/// `cortex_core::yaml_lite` (2-space indented block sequences `- signer: ...` and `|-` scalars)
/// and standard YAML 1.2 parsers.
pub(super) fn render_frontmatter_yaml_lite_compatible(
    map: &serde_yaml::Mapping,
) -> io::Result<String> {
    let mut out = String::new();
    emit_yaml_mapping(&mut out, map, 0)?;
    Ok(out.trim_end().to_string())
}
