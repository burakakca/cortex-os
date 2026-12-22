//! Lightweight, zero-unsafe, bounded YAML-1.2 subset parser & emitter (`< 50 KB`)
//! converting block mappings, block sequences (`- key: val` and `- scalar`), inline
//! flow arrays (`[a, b]`), multiline `|` / `>` scalars, and scalars directly into
//! [`serde_json::Value`] for typed `serde` deserialization without external C/YAML crates.

use crate::yaml_lite_scalars::{clean_key, collect_block_scalar, parse_scalar};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

/// Maximum permitted YAML nesting depth (flow arrays + block structures) to prevent stack overflow.
pub const MAX_YAML_DEPTH: usize = 32;
/// Maximum permitted YAML document size in bytes (`1 MiB`).
pub const MAX_YAML_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct YamlLine {
    pub(crate) indent: usize,
    pub(crate) text: String,
    pub(crate) raw_content: String,
    pub(crate) is_blank_in_block: bool,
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

pub(crate) fn check_yaml_depth(depth: usize) -> Result<(), String> {
    if depth >= MAX_YAML_DEPTH {
        return Err(format!(
            "YAML nesting depth exceeds maximum allowed depth ({MAX_YAML_DEPTH})"
        ));
    }
    Ok(())
}

fn is_block_scalar_indicator(raw_v: &str) -> bool {
    matches!(raw_v, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn check_block_scalar_header(raw_v: &str) -> Result<bool, String> {
    if is_block_scalar_indicator(raw_v) {
        return Ok(true);
    }
    if raw_v.starts_with('|') || raw_v.starts_with('>') {
        return Err(format!("unsupported YAML block scalar header `{raw_v}`"));
    }
    Ok(false)
}

fn preprocess_lines(input: &str) -> Result<Vec<YamlLine>, String> {
    let mut out = Vec::new();
    let mut in_block_parent_indent: Option<usize> = None;
    let mut ended_with_dots = false;

    for raw_line in input.lines() {
        let line_no_cr = raw_line.trim_end_matches('\r');
        let indent = line_no_cr.chars().take_while(|&c| c == ' ').count();
        let raw_after_indent = &line_no_cr[indent..];

        if ended_with_dots {
            let without_comment = strip_yaml_comment(line_no_cr);
            if !without_comment.trim().is_empty() {
                return Err(format!(
                    "unexpected YAML content after document end marker `...`: `{}`",
                    without_comment.trim()
                ));
            }
            continue;
        }

        if let Some(parent_indent) = in_block_parent_indent {
            if line_no_cr.trim().is_empty() {
                out.push(YamlLine {
                    indent: parent_indent + 1,
                    text: String::new(),
                    raw_content: String::new(),
                    is_blank_in_block: true,
                });
                continue;
            }
            if indent > parent_indent {
                // Inside a `|` / `>` block scalar: preserve lines verbatim (including indented
                // `---`, `...`, and `# ...` text) without triggering document markers or comments.
                out.push(YamlLine {
                    indent,
                    text: raw_after_indent.to_string(),
                    raw_content: raw_after_indent.to_string(),
                    is_blank_in_block: false,
                });
                continue;
            }
            in_block_parent_indent = None;
        }

        if line_no_cr.trim().is_empty() {
            continue;
        }
        if raw_after_indent.starts_with('\t') {
            return Err("disallowed tab indentation in YAML".to_string());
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
            ended_with_dots = true;
            continue;
        }
        let without_comment = strip_yaml_comment(line_no_cr).trim_end();
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("- ") {
            let rest_trimmed = rest.trim();
            if check_block_scalar_header(rest_trimmed)? {
                in_block_parent_indent = Some(indent);
            } else if let Some((_, raw_v)) = split_key_value(rest_trimmed)
                && check_block_scalar_header(raw_v)?
            {
                in_block_parent_indent = Some(indent + 2);
            }
        } else if let Some((_, raw_v)) = split_key_value(trimmed)
            && check_block_scalar_header(raw_v)?
        {
            in_block_parent_indent = Some(indent);
        }

        out.push(YamlLine {
            indent,
            text: trimmed.to_string(),
            raw_content: raw_after_indent.to_string(),
            is_blank_in_block: false,
        });
    }
    Ok(out)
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
        if is_block_scalar_indicator(rest_trimmed) {
            *cursor += 1;
            arr.push(Value::String(collect_block_scalar(
                lines,
                cursor,
                seq_indent,
                rest_trimmed,
            )?));
            continue;
        }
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
            } else if is_block_scalar_indicator(raw_v) {
                Value::String(collect_block_scalar(lines, cursor, item_prop_indent, raw_v)?)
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
        } else if is_block_scalar_indicator(raw_v) {
            Value::String(collect_block_scalar(lines, cursor, map_indent, raw_v)?)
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
    let lines = preprocess_lines(yaml)?;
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
            "first line\n---\nmiddle line\n...\n# literal hash inside block scalar\n"
        );
        assert_eq!(val["folded"], "alpha --- beta");
        assert_eq!(val["items"][0]["name"], "item1");
        assert_eq!(val["items"][0]["notes"], "note1\n---\nnote2\n...");
        assert_eq!(val["items"][0]["ok"], true);
        assert_eq!(val["after"], "intact");
        assert!(val.get("second_doc_key").is_none());

        // Top-level `...` immediately after a block scalar terminates cleanly when followed only by
        // whitespace/comments, and fails closed if followed by non-comment trailing content.
        let ended_with_dots = "body: |\n  inside\n  ...\n...\n# trailing comment\n";
        let v2 = parse_yaml_to_json_value(ended_with_dots).expect("top-level ... terminates");
        assert_eq!(v2["body"], "inside\n...\n");
        let trailing_after_dots = "body: |\n  inside\n...\ntrailing: forbidden\n";
        assert!(
            parse_yaml_to_json_value(trailing_after_dots).is_err(),
            "non-comment content after `...` must fail closed"
        );
    }

    #[test]
    fn yaml_lite_rejects_parser_confusion_vectors_matching_serde_yaml_safety() {
        // Escaped space `\ ` matches `serde_yaml` 1:1.
        let esc_space = "k: \"a\\ b\"\n";
        let lite_sp = parse_yaml_to_json_value(esc_space).expect("escaped space parses");
        let serde_sp: Value = serde_yaml::from_str(esc_space).expect("serde_yaml escaped space");
        assert_eq!(lite_sp, serde_sp);
        assert_eq!(lite_sp["k"], "a b");

        // Anchors, aliases, tags, unknown escapes, tab indentation, less-indented block lines,
        // flow mappings inside flow sequences, and explicit block indent headers MUST fail closed.
        for hostile in [
            "x_ref: &g \"**\"\nexclude_path_globs: [*g]\n",
            "exclude_path_globs: [*alias]\n",
            "exclude_path_globs: [!x \"**\"]\n",
            "path_globs: [!!str \"crates/**\"]\n",
            "tag_scalar: !custom foo\n",
            "reserved_at: @foo\n",
            "reserved_bt: `foo\n",
            "reserved_pct: %YAML\n",
            "bad_escape: \"hello\\zworld\"\n",
            "bad_nl_escape: \"hello\\Nworld\"\n",
            "bad_block_header: |2\n  hello\n",
            "bad_folded_header: >-2\n  hello\n",
            "bad_block_indent: |\n    line1\n  dedented\n",
            "bad_folded_indent: >\n    line1\n  dedented\n",
            "parent:\n\tchild: 1\n",
            "items: [a: b]\n",
            "items: [only_key:]\n",
        ] {
            assert!(
                parse_yaml_to_json_value(hostile).is_err(),
                "yaml_lite must fail closed on parser-confusion vector: {hostile:?}"
            );
        }
    }

    #[test]
    fn yaml_lite_matches_serde_yaml_on_block_scalars_chomping_quotes_and_delimiters() {
        let doc = "\
uid: ADR-20261222-ABCDEF
amends:
- ADR-0001
assumptions:
- |-
  line one
  line two
- |

  leading blank
  middle

  tail
- |+
  keep one

- >
  para one line a
  para one line b

  para two
    indented code
  after code
- >-
  folded strip a
  folded strip b
- >+
  folded keep

- \"SLA: p99 <= 50ms # keep hash\"
- 'Note: don''t skip: colon'
revisit_if:
  - |-
    trigger a
    trigger b
  - \"Error rate > 1%\"
nested_flow: [\"alpha, beta\", 'don''t', [\"inner\"]]
empty_map: {}
";
        let lite_val = parse_yaml_to_json_value(doc).expect("yaml_lite parse");
        let serde_val: Value = serde_yaml::from_str(doc).expect("serde_yaml parse");
        assert_eq!(lite_val, serde_val, "yaml_lite must match serde_yaml exactly");

        // Malformed quotes & flow delimiters must fail closed in BOTH parsers.
        for bad in [
            "key: \"unclosed\n",
            "key: \"dangling\\\"\n",
            "key: \"foo\" \"bar\"\n",
            "key: \"foo\" trailing\n",
            "key: 'unclosed\n",
            "key: 'foo' trailing\n",
            "key: [a, b\n",
            "key: [\"a\"] [\"b\"]\n",
            "key: [\"unclosed]\n",
            "key: {a: 1\n",
        ] {
            assert!(
                parse_yaml_to_json_value(bad).is_err(),
                "yaml_lite must reject malformed input: {bad:?}"
            );
            assert!(
                serde_yaml::from_str::<Value>(bad).is_err(),
                "serde_yaml sanity check for malformed input: {bad:?}"
            );
        }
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
