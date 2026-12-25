//! Canonical XML escaping (5-entity attribute escaping and XML 1.0 §2.4 3-entity element-text
//! escaping) and CSPRNG boundary-nonce helpers.

#![forbid(unsafe_code)]

use crate::ipc_auth::fill_os_csprng_bytes;
use std::io;

/// Escape all 5 XML special characters (`&`, `<`, `>`, `"`, `'`) for XML attribute values and
/// full-escaping callers.
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Escape the 3 structural XML character-data delimiters (`&`, `<`, `>`) for XML element text
/// bodies per XML 1.0 §2.4, neutralizing tag injection, entity injection, and `]]>` CDATA
/// breakout while preserving literal `'` and `"` inside Markdown code spans and prose.
pub fn xml_escape_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// Exact UTF-8 byte length of [`xml_escape_text`] without heap allocation.
#[inline]
pub fn escaped_xml_text_len(raw: &str) -> usize {
    raw.bytes()
        .map(|b| match b {
            b'&' => 5,
            b'<' | b'>' => 4,
            _ => 1,
        })
        .fold(0usize, usize::saturating_add)
}

/// Maximum post-escape UTF-8 byte length for a rendered `<symbol>` doc + relations summary.
pub const MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES: usize = 200;
const MAX_COMPACT_RELATIONS: usize = 3;
const MAX_COMPACT_RELATIONS_BYTES: usize = 160;
const MAX_COMPACT_RELATIONS_WITH_DOC_BYTES: usize = 110;
const MIN_DOC_WITH_RELATIONS_BYTES: usize = 48;
const RELATIONS_SEP: &str = " | relations: ";
const RELATIONS_PREFIX: &str = "relations: ";

#[inline]
fn char_escaped_text_len(ch: char) -> usize {
    match ch {
        '&' => 5,
        '<' | '>' => 4,
        _ => ch.len_utf8(),
    }
}

/// Split a compact relations tail into whole relation labels on `", "` strictly outside matched
/// `` `...` ``, `<...>`, `(...)`, `[...]`, and `{...}` groups (ignoring `->` / `=>` arrows and
/// unmatched delimiters such as `operator<` so unbalanced syntax never swallows later splits).
pub fn split_whole_relations(rel_body: &str) -> Vec<&str> {
    let bytes = rel_body.as_bytes();
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut depth_delta = vec![0i32; bytes.len() + 1];

    // Pass 1a: locate paired inline backtick spans so delimiters inside backticks stay opaque,
    // while an odd trailing backtick does not suppress commas.
    let mut in_paired_tick = vec![false; bytes.len()];
    let mut open_tick: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'`' {
            if let Some(start) = open_tick.take() {
                depth_delta[start] += 1;
                depth_delta[i + 1] -= 1;
                for flag in &mut in_paired_tick[start..=i] {
                    *flag = true;
                }
            } else {
                open_tick = Some(i);
            }
        }
    }

    // Pass 1b: match balanced `<...>`, `(...)`, `[...]`, `{...}` pairs outside paired backticks.
    let mut angle_stack: Vec<usize> = Vec::new();
    let mut paren_stack: Vec<usize> = Vec::new();
    let mut bracket_stack: Vec<usize> = Vec::new();
    let mut brace_stack: Vec<usize> = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        if in_paired_tick[i] {
            continue;
        }
        match b {
            b'<' => angle_stack.push(i),
            b'>' => {
                let prev = i.checked_sub(1).and_then(|p| bytes.get(p).copied());
                if !matches!(prev, Some(b'-' | b'='))
                    && let Some(start) = angle_stack.pop()
                {
                    depth_delta[start] += 1;
                    depth_delta[i + 1] -= 1;
                }
            }
            b'(' => paren_stack.push(i),
            b')' => {
                if let Some(start) = paren_stack.pop() {
                    depth_delta[start] += 1;
                    depth_delta[i + 1] -= 1;
                }
            }
            b'[' => bracket_stack.push(i),
            b']' => {
                if let Some(start) = bracket_stack.pop() {
                    depth_delta[start] += 1;
                    depth_delta[i + 1] -= 1;
                }
            }
            b'{' => brace_stack.push(i),
            b'}' => {
                if let Some(start) = brace_stack.pop() {
                    depth_delta[start] += 1;
                    depth_delta[i + 1] -= 1;
                }
            }
            _ => {}
        }
    }

    // Pass 2: split on `", "` strictly at matched-delimiter depth 0.
    let mut out = Vec::new();
    let mut cur_depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        cur_depth += depth_delta[i];
        if cur_depth == 0 && bytes[i] == b',' && bytes.get(i + 1) == Some(&b' ') {
            out.push(rel_body[start..i].trim());
            cur_depth += depth_delta[i + 1];
            i += 2;
            start = i;
            continue;
        }
        i += 1;
    }
    out.push(rel_body[start..].trim());
    out.retain(|s| !s.is_empty());
    out
}

/// Exact single-pass `O(N)` fit of an unescaped doc summary into `max_esc_bytes` post-XML-text
/// escaped bytes, preserving word and delimiter boundaries without heuristic retries or spurious
/// drops on trailing `<`/`>`/`&` characters.
pub fn flat_fit_escaped_summary(raw: &str, max_esc_bytes: usize) -> String {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if !normalized.chars().any(char::is_alphanumeric) {
        return String::new();
    }
    let max_esc = max_esc_bytes.min(MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES);
    if max_esc == 0 {
        return String::new();
    }
    if escaped_xml_text_len(&normalized) <= max_esc {
        return xml_escape_text(&normalized);
    }
    if max_esc <= 3 {
        return String::new();
    }
    let content_limit = max_esc - 3;
    let mut esc_acc = 0usize;
    let mut raw_cut = 0usize;
    for (idx, ch) in normalized.char_indices() {
        let ch_esc = char_escaped_text_len(ch);
        if esc_acc + ch_esc > content_limit {
            break;
        }
        esc_acc += ch_esc;
        raw_cut = idx + ch.len_utf8();
    }
    if raw_cut == 0 {
        return String::new();
    }
    let truncated =
        crate::scip_prune::truncate_symbol_summary_clean_at_limit(&normalized, raw_cut);
    if truncated.is_empty() {
        return String::new();
    }
    let escaped = xml_escape_text(&truncated);
    debug_assert!(escaped.len() <= max_esc);
    if escaped.len() <= max_esc {
        escaped
    } else {
        String::new()
    }
}

fn fit_relations_only_labels(mut rels: Vec<String>, max_esc_bytes: usize) -> (String, u8) {
    rels.retain(|r| r.chars().any(char::is_alphanumeric));
    let cap = max_esc_bytes.min(MAX_COMPACT_RELATIONS_BYTES);
    while !rels.is_empty() {
        let rel_str = rels.join(", ");
        if RELATIONS_PREFIX.len() + escaped_xml_text_len(&rel_str) <= cap {
            let count = rels.len().min(u8::MAX as usize) as u8;
            return (format!("{RELATIONS_PREFIX}{}", xml_escape_text(&rel_str)), count);
        }
        rels.pop();
    }
    (String::new(), 0)
}

fn is_canonical_legacy_scip_relation_label(label: &str) -> bool {
    let trimmed = label.trim();
    const CANONICAL_REL_KINDS: [&str; 6] = [
        "CALLS",
        "REFERENCES",
        "IMPLEMENTS",
        "EXPORTS",
        "TYPE_DEF",
        "TYPE_REF",
    ];
    for kind in CANONICAL_REL_KINDS {
        if let Some(after_kind) = trimmed.strip_prefix(kind)
            && let Some(target) = after_kind
                .strip_prefix(" -> ")
                .or_else(|| after_kind.strip_prefix(' '))
        {
            let target_trimmed = target.trim();
            return !target_trimmed.is_empty()
                && target_trimmed != "->"
                && target_trimmed.chars().any(char::is_alphanumeric);
        }
    }
    false
}

/// Single-stage unified fitter for a `<symbol>` summary returning `(escaped_summary, rel_count)`
/// where `rel_count` is the exact number of packed outgoing relations before XML escaping.
/// Combines optional doc prose and structured `outgoing_relations` (falling back to legacy
/// `" | relations: "` / `"relations: "` parsing when `outgoing_relations` is empty and every
/// parsed relation carries a canonical SCIP relation prefix) and collapses whitespace on all
/// relation labels so untrusted SCIP strings never inject extra lines.
pub fn fit_escaped_symbol_summary_with_rel_count(
    raw_doc: Option<&str>,
    outgoing_relations: &[String],
    max_esc_bytes: usize,
) -> (String, u8) {
    let max_esc = max_esc_bytes.min(MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES);
    if max_esc == 0 {
        return (String::new(), 0);
    }

    let (doc_part_opt, rel_labels): (Option<String>, Vec<String>) = if !outgoing_relations.is_empty()
    {
        let doc_norm = raw_doc
            .map(|d| d.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|d| d.chars().any(char::is_alphanumeric));
        let labels = crate::scip_prune::compact_scip_relation_labels(
            outgoing_relations,
            MAX_COMPACT_RELATIONS,
        )
        .into_iter()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| l.chars().any(char::is_alphanumeric))
        .collect();
        (doc_norm, labels)
    } else if let Some(raw) = raw_doc {
        let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if !normalized.chars().any(char::is_alphanumeric) {
            return (String::new(), 0);
        }
        if let Some(rel_body) = normalized
            .strip_prefix(RELATIONS_PREFIX)
            .or_else(|| normalized.strip_prefix(RELATIONS_SEP.trim_start()))
        {
            let parsed = split_whole_relations(rel_body);
            if !parsed.is_empty()
                && parsed
                    .iter()
                    .all(|label| is_canonical_legacy_scip_relation_label(label))
            {
                let labels = parsed.into_iter().map(ToOwned::to_owned).collect();
                (None, labels)
            } else {
                (Some(normalized), Vec::new())
            }
        } else if let Some((doc_part, rel_body)) = normalized.split_once(RELATIONS_SEP) {
            let parsed = split_whole_relations(rel_body);
            if !parsed.is_empty()
                && parsed
                    .iter()
                    .all(|label| is_canonical_legacy_scip_relation_label(label))
            {
                let doc_clean = if doc_part.chars().any(char::is_alphanumeric) {
                    Some(doc_part.trim().to_string())
                } else {
                    None
                };
                let labels = parsed.into_iter().map(ToOwned::to_owned).collect();
                (doc_clean, labels)
            } else {
                (Some(normalized), Vec::new())
            }
        } else {
            (Some(normalized), Vec::new())
        }
    } else {
        return (String::new(), 0);
    };

    let doc_at_max = doc_part_opt
        .as_deref()
        .map(|d| flat_fit_escaped_summary(d, max_esc))
        .filter(|s| !s.is_empty());

    let Some(doc_full_escaped) = doc_at_max else {
        return fit_relations_only_labels(rel_labels, max_esc);
    };

    let doc_part = doc_part_opt.as_deref().unwrap_or("");
    let mut rels: Vec<String> = rel_labels
        .into_iter()
        .filter(|r| r.chars().any(char::is_alphanumeric))
        .collect();
    if rels.is_empty() {
        return (doc_full_escaped, 0);
    }

    // Reserve only what the doc actually needs up to `MIN_DOC_WITH_RELATIONS_BYTES` so short docs
    // never crowd out relations under moderate/tight caps.
    let min_doc_reserve = MIN_DOC_WITH_RELATIONS_BYTES.min(doc_full_escaped.len());
    let rel_cap = MAX_COMPACT_RELATIONS_WITH_DOC_BYTES
        .min(max_esc.saturating_sub(min_doc_reserve + RELATIONS_SEP.len()));
    while !rels.is_empty() && escaped_xml_text_len(&rels.join(", ")) > rel_cap {
        rels.pop();
    }

    while !rels.is_empty() {
        let rel_str = rels.join(", ");
        let rel_cost = escaped_xml_text_len(&rel_str) + RELATIONS_SEP.len();
        let doc_budget = max_esc.saturating_sub(rel_cost);
        let doc_esc = flat_fit_escaped_summary(doc_part, doc_budget);
        if !doc_esc.is_empty() {
            let count = rels.len().min(u8::MAX as usize) as u8;
            return (
                format!("{doc_esc}{RELATIONS_SEP}{}", xml_escape_text(&rel_str)),
                count,
            );
        }
        rels.pop();
    }

    (doc_full_escaped, 0)
}

/// Single-stage unified fitter for a `<symbol>` summary combining optional doc prose and
/// structured `outgoing_relations`.
pub fn fit_escaped_symbol_summary(
    raw_doc: Option<&str>,
    outgoing_relations: &[String],
    max_esc_bytes: usize,
) -> String {
    fit_escaped_symbol_summary_with_rel_count(raw_doc, outgoing_relations, max_esc_bytes).0
}

/// Generate a `128-bit` (`32` lowercase hex chars) CSPRNG boundary nonce from OS `/dev/urandom`.
pub fn generate_csprng_nonce_hex() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    fill_os_csprng_bytes(&mut bytes)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for &b in &bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_and_nonce_work() {
        assert_eq!(
            xml_escape(r#"<tag a="1" b='2'>&</tag>"#),
            "&lt;tag a=&quot;1&quot; b=&apos;2&apos;&gt;&amp;&lt;/tag&gt;"
        );
        let text_sample = r#"</cortex_context_abc> ]]> `'i'` & "strict" <inject>"#;
        let escaped_text = xml_escape_text(text_sample);
        assert_eq!(
            escaped_text,
            r#"&lt;/cortex_context_abc&gt; ]]&gt; `'i'` &amp; "strict" &lt;inject&gt;"#
        );
        assert_eq!(escaped_xml_text_len(text_sample), escaped_text.len());
        assert_eq!(
            escaped_xml_text_len("Turkish `'İ'` & `<T>`"),
            xml_escape_text("Turkish `'İ'` & `<T>`").len()
        );
        let n1 = generate_csprng_nonce_hex().expect("nonce 1");
        let n2 = generate_csprng_nonce_hex().expect("nonce 2");
        assert_eq!(n1.len(), 32);
        assert!(n1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(n1, n2);

        // Pre-escape relation counting handles generic commas and doc prose containing
        // literal `" | relations: "` without post-escape misparsing.
        let generic_rels = vec![
            "CALLS -> src/map.rs::rust-analyzer cargo app 0.1.0 map/impl#[`HashMap<K, V>`]insert()."
                .to_string(),
        ];
        let (gen_sum, gen_cnt) =
            fit_escaped_symbol_summary_with_rel_count(None, &generic_rels, 200);
        assert_eq!(gen_cnt, 1);
        assert!(gen_sum.contains("&lt;K, V&gt;"));

        let prose_rels = vec!["CALLS -> src/real.rs::app real/callee().".to_string()];
        let prose_doc =
            "Formats doc | relations: a, b, c with long explanation text that clips tightly.";
        let (tight_sum, tight_cnt) =
            fit_escaped_symbol_summary_with_rel_count(Some(prose_doc), &prose_rels, 70);
        assert_eq!(tight_cnt, 0, "doc-only fit must count 0 relations: {tight_sum:?}");
        let (full_sum, full_cnt) =
            fit_escaped_symbol_summary_with_rel_count(Some(prose_doc), &prose_rels, 200);
        assert_eq!(full_cnt, 1, "single packed relation must count 1: {full_sum:?}");

        // Zero-relation doc prose containing `" | relations: "` must not be mis-split as relations.
        let (prose_only_sum, prose_only_cnt) =
            fit_escaped_symbol_summary_with_rel_count(Some(prose_doc), &[], 200);
        assert_eq!(prose_only_cnt, 0);
        assert!(prose_only_sum.contains("| relations: a, b, c"));

        // Legacy canonical SCIP relation strings still parse when outgoing_relations is empty,
        // including targets containing Rust function arrows (`Fn() -> A`), while uppercase prose
        // arrows (`K -> V`, `_ -> default`) stay doc prose with 0 relations.
        let (legacy_sum, legacy_cnt) = fit_escaped_symbol_summary_with_rel_count(
            Some("Legacy doc | relations: CALLS callee(), IMPLEMENTS Trait"),
            &[],
            200,
        );
        assert_eq!(legacy_cnt, 2);
        assert!(legacy_sum.contains("CALLS callee()"));

        let (fn_arrow_sum, fn_arrow_cnt) = fit_escaped_symbol_summary_with_rel_count(
            Some("relations: CALLS mod/Map<Fn() -> A, B>::get()"),
            &[],
            200,
        );
        assert_eq!(fn_arrow_cnt, 1);
        assert!(fn_arrow_sum.contains("CALLS mod/Map&lt;Fn() -&gt; A, B&gt;::get()"));

        for prose_arrow in [
            "Converts map | relations: K -> V",
            "relations: _ -> default",
        ] {
            let (arrow_sum, arrow_cnt) =
                fit_escaped_symbol_summary_with_rel_count(Some(prose_arrow), &[], 200);
            assert_eq!(
                arrow_cnt, 0,
                "non-canonical arrow prose must stay 0 relations: {arrow_sum:?}"
            );
        }
    }
}
