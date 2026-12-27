//! Single-source `NodeType::Decision`-only Decision-first passage construction and shared ADR
//! body-line filtering for dense passage indexing, FTS5 conjunction DF, and revoked-decision DF
//! (`ADR-20261226-475637`).

#![forbid(unsafe_code)]

use super::sentence::{
    is_decision_heading, is_markdown_table_or_rule, strip_node_metadata_headers,
};
use super::{estimate_bpe_tokens, truncate_utf8_to_token_budget};
use crate::adr_frontmatter_lint::parse_atx_heading;
use crate::schema::NodeType;
use crate::tensor::Embedder;
use std::borrow::Cow;

/// Lead token budget for `## Decision` prose when a concise `## Context` slice follows.
const DECISION_PASSAGE_BUDGET_WITH_CONTEXT: usize = 360;

/// Lead token budget for `## Decision` prose when no `## Context` section is present.
const DECISION_PASSAGE_BUDGET_SOLO: usize = 430;

/// Combined BPE token target for `## Decision` + concise `## Context` leaving headroom for
/// `"passage: <title>\n"` inside the 512-token E5 sequence cap.
const COMBINED_DECISION_CONTEXT_TARGET_TOKENS: usize = 440;

/// Minimum and maximum BPE tokens allocated to the trailing concise `## Context` slice.
const CONTEXT_PASSAGE_MIN_TOKENS: usize = 70;
const CONTEXT_PASSAGE_MAX_TOKENS: usize = 110;

/// Maximum number of structural blocks distributed during balanced `## Decision` distillation.
const MAX_DECISION_PASSAGE_BLOCKS: usize = 12;

/// Minimum per-block BPE token allocation during balanced `## Decision` distillation.
const MIN_BLOCK_PASSAGE_TOKENS: usize = 24;

/// Line-level structural state emitted by [`for_each_adr_body_line`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdrBodyLineMeta {
    pub in_fence: bool,
    pub in_decision: bool,
    pub is_decision_h3: bool,
    pub in_steelman: bool,
    pub is_metadata_yaml: bool,
    pub is_non_decision_boilerplate: bool,
}

fn update_fence_state(trimmed: &str, fence_state: &mut Option<(u8, usize)>) {
    let first_b = trimmed.as_bytes().first().copied();
    if let Some((f_char, f_len)) = *fence_state {
        if first_b == Some(f_char) {
            let run = trimmed.bytes().take_while(|&b| b == f_char).count();
            if run >= f_len && trimmed[run..].trim().is_empty() {
                *fence_state = None;
            }
        }
    } else if matches!(first_b, Some(b'`') | Some(b'~')) {
        let f_char = first_b.unwrap();
        let run = trimmed.bytes().take_while(|&b| b == f_char).count();
        if run >= 3 && (f_char == b'~' || !trimmed[run..].contains('`')) {
            *fence_state = Some((f_char, run));
        }
    }
}

fn line_indent_columns(line: &str) -> usize {
    let mut cols = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => cols += 1,
            b'\t' => cols += 2,
            _ => break,
        }
    }
    cols
}

fn starts_list_item(trimmed: &str) -> bool {
    if trimmed.starts_with("- ") || trimmed.starts_with("* ") {
        return true;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i > 0 && i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1] == b' '
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3
        && matches!(bytes[0], b'-' | b'*' | b'_')
        && bytes.iter().all(|&b| b == bytes[0] || b == b' ')
        && bytes.iter().filter(|&&b| b == bytes[0]).count() >= 3
}

/// Match leading non-normative ADR metadata bullet labels (`- **Scope boundary:**`,
/// `- **Lifecycle:**`, `- **Steelman:**`, `- **Status:**`, `- **Target release:**`,
/// `- **Verification contract:**`, `- **Scope:**`) anchored strictly to `- ` or `* ` bullets.
pub(crate) fn is_non_decision_boilerplate_bullet(trimmed: &str) -> bool {
    let Some(after_marker) = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
    else {
        return false;
    };
    let rest = after_marker.trim_start();
    let unbold = rest
        .strip_prefix("**")
        .or_else(|| rest.strip_prefix("__"))
        .unwrap_or(rest);
    let low = unbold.to_ascii_lowercase();
    const LABELS: [&str; 7] = [
        "scope boundary",
        "scope",
        "lifecycle",
        "steelman",
        "status",
        "target release",
        "verification contract",
    ];
    LABELS.iter().any(|label| {
        let Some(tail) = low.strip_prefix(label) else {
            return false;
        };
        let tail = tail.trim_start();
        tail.starts_with(':')
            || tail.starts_with("**:")
            || tail.starts_with("__:")
            || tail.starts_with(":**")
            || tail.starts_with(":__")
    })
}

fn is_metadata_yaml_key(trimmed: &str) -> bool {
    trimmed.starts_with("path_globs:") || trimmed.starts_with("risk_tags:")
}

/// Walk every line of an ADR body tracking fenced code blocks, all 14 `is_decision_heading`
/// variants, H2 Steelman sections, `path_globs:`/`risk_tags:` YAML header/trailer blocks, and
/// multi-line non-decision boilerplate bullet blocks. Stops early when `visit` returns `false`.
pub(crate) fn for_each_adr_body_line<'a>(
    body: &'a str,
    mut visit: impl FnMut(&'a str, AdrBodyLineMeta) -> bool,
) {
    let mut in_decision = false;
    let mut in_steelman = false;
    let mut fence_state: Option<(u8, usize)> = None;
    let mut in_meta_yaml = false;
    let mut skip_bullet_indent: Option<usize> = None;
    let mut saw_blank_in_skip = false;

    for line in body.lines() {
        let trimmed = line.trim();
        let was_in_fence = fence_state.is_some();
        update_fence_state(trimmed, &mut fence_state);
        let in_fence = was_in_fence || fence_state.is_some();

        let mut is_metadata_yaml = false;
        let mut is_boilerplate = false;
        if !in_fence {
            if let Some((hashes, heading)) =
                crate::adr_frontmatter_lint::parse_atx_heading(trimmed)
            {
                if hashes == 1 {
                    in_decision = false;
                    in_steelman = false;
                } else if hashes == 2 {
                    in_decision = is_decision_heading(trimmed);
                    in_steelman = heading.to_ascii_lowercase().contains("steelman");
                }
                in_meta_yaml = false;
                skip_bullet_indent = None;
                saw_blank_in_skip = false;
            } else if trimmed.starts_with('#') {
                in_meta_yaml = false;
                skip_bullet_indent = None;
                saw_blank_in_skip = false;
            } else {
                if in_meta_yaml {
                    if trimmed.starts_with("- ") {
                        is_metadata_yaml = true;
                    } else {
                        in_meta_yaml = false;
                    }
                }
                if !is_metadata_yaml && is_metadata_yaml_key(trimmed) {
                    is_metadata_yaml = true;
                    let after_colon = trimmed.split_once(':').map_or("", |(_, v)| v.trim());
                    if after_colon.is_empty() {
                        in_meta_yaml = true;
                    }
                    skip_bullet_indent = None;
                    saw_blank_in_skip = false;
                } else if !is_metadata_yaml && !in_decision && !in_steelman {
                    let indent = line_indent_columns(line);
                    if let Some(base_indent) = skip_bullet_indent {
                        if trimmed.is_empty() {
                            saw_blank_in_skip = true;
                            is_boilerplate = true;
                        } else if trimmed.starts_with('|') || is_horizontal_rule(trimmed) {
                            skip_bullet_indent = None;
                            saw_blank_in_skip = false;
                        } else if indent > base_indent {
                            saw_blank_in_skip = false;
                            is_boilerplate = true;
                        } else if !saw_blank_in_skip && !starts_list_item(trimmed) {
                            is_boilerplate = true;
                        } else {
                            skip_bullet_indent = None;
                            saw_blank_in_skip = false;
                        }
                    }
                    if !is_boilerplate
                        && skip_bullet_indent.is_none()
                        && is_non_decision_boilerplate_bullet(trimmed)
                    {
                        skip_bullet_indent = Some(indent);
                        saw_blank_in_skip = false;
                        is_boilerplate = true;
                    }
                }
            }
        } else if skip_bullet_indent.is_some() && !in_decision {
            is_boilerplate = true;
        }

        let is_decision_h3 =
            !in_fence && !in_steelman && !is_boilerplate && !is_metadata_yaml && in_decision && trimmed.starts_with("### ");
        let meta = AdrBodyLineMeta {
            in_fence,
            in_decision,
            is_decision_h3,
            in_steelman,
            is_metadata_yaml,
            is_non_decision_boilerplate: is_boilerplate,
        };
        if !visit(line, meta) {
            break;
        }
    }
}

fn is_context_heading(trimmed: &str) -> bool {
    let Some((2, heading)) = parse_atx_heading(trimmed) else {
        return false;
    };
    let title = heading.to_lowercase();
    title == "context"
        || title.starts_with("context ")
        || title.starts_with("context:")
        || title == "background"
        || title == "problem"
        || title == "problem statement"
        || title == "motivation"
        || title == "bağlam"
        || title == "baglam"
}

fn is_top_level_numbered_clause(line: &str) -> bool {
    if line_indent_columns(line) > 0 {
        return false;
    }
    let trimmed = line.trim();
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i > 0 && i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1] == b' '
}

fn is_top_level_bullet(line: &str) -> bool {
    line_indent_columns(line) == 0 && (line.starts_with("- ") || line.starts_with("* "))
}

fn partition_decision_blocks<'a>(lines: &[&'a str]) -> Vec<String> {
    let h3_count = lines
        .iter()
        .filter(|l| l.trim_start().starts_with("### "))
        .count();
    let num_count = lines
        .iter()
        .filter(|l| is_top_level_numbered_clause(l))
        .count();
    let bullet_count = lines.iter().filter(|l| is_top_level_bullet(l)).count();

    let is_boundary: fn(&str) -> bool = if h3_count >= 2 {
        |l| l.trim_start().starts_with("### ")
    } else if num_count >= 2 {
        is_top_level_numbered_clause
    } else if bullet_count >= 2 {
        is_top_level_bullet
    } else {
        |_| false
    };

    let mut blocks: Vec<Vec<&'a str>> = Vec::new();
    for &line in lines {
        if is_boundary(line) && blocks.len() < MAX_DECISION_PASSAGE_BLOCKS {
            blocks.push(vec![line]);
        } else if let Some(last) = blocks.last_mut() {
            last.push(line);
        } else {
            blocks.push(vec![line]);
        }
    }

    blocks
        .into_iter()
        .map(|b| b.join("\n").trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn distill_decision_lines_for_passage(lines: &[&str], budget_tokens: usize) -> String {
    let joined = lines.join("\n");
    let joined_trimmed = joined.trim();
    if estimate_bpe_tokens(joined_trimmed) <= budget_tokens {
        return joined_trimmed.to_string();
    }

    let blocks = partition_decision_blocks(lines);
    if blocks.len() <= 1 {
        return truncate_utf8_to_token_budget(joined_trimmed, budget_tokens).to_string();
    }

    let demands: Vec<usize> = blocks.iter().map(|b| estimate_bpe_tokens(b)).collect();
    let mut caps = vec![0usize; blocks.len()];
    let mut remaining = budget_tokens;
    let mut active: Vec<usize> = (0..blocks.len()).collect();
    while !active.is_empty() && remaining > 0 {
        let share = (remaining / active.len()).max(MIN_BLOCK_PASSAGE_TOKENS).min(remaining);
        let mut next_active = Vec::new();
        let mut progressed = false;
        for &idx in &active {
            let need = demands[idx].saturating_sub(caps[idx]);
            if need <= share {
                caps[idx] += need;
                remaining = remaining.saturating_sub(need);
                progressed = true;
            } else {
                next_active.push(idx);
            }
        }
        if !progressed {
            let even = (remaining / next_active.len()).max(1);
            for &idx in &next_active {
                let take = even.min(remaining);
                caps[idx] += take;
                remaining = remaining.saturating_sub(take);
            }
            break;
        }
        active = next_active;
    }

    let mut out = Vec::with_capacity(blocks.len());
    for (block, cap) in blocks.iter().zip(caps) {
        if cap == 0 {
            continue;
        }
        let slice = truncate_utf8_to_token_budget(block, cap).trim();
        if !slice.is_empty() {
            out.push(slice.to_string());
        }
    }
    out.join("\n")
}

/// Construct the canonical passage body passed into [`Embedder::embed_passage`] for a stored node.
///
/// Non-`Decision` types (`Rule`, `Axiom`, `Convention`, `Gotcha`, `AntiPattern`) pass through
/// untouched. Structured `NodeType::Decision` ADRs place normative `## Decision` prose first
/// (distributed evenly across top-level subsections when longer than the single-vector token
/// window), followed by a concise `## Context` slice, excluding metadata trailers, boilerplate
/// bullets, markdown tables/rules, and non-normative sections (`## Consequences`,
/// `## Relationship to Prior ADRs`, `## Alternatives Considered`, `## Steelman Coverage`,
/// `## Human Sealing`). Heading-less plain `Decision` bodies pass through unchanged.
pub fn build_node_passage_text<'a>(node_type: NodeType, body: &'a str) -> Cow<'a, str> {
    if node_type != NodeType::Decision {
        return Cow::Borrowed(body);
    }

    let mut saw_decision_heading = false;
    let mut in_context = false;
    let mut has_metadata_trailer = false;
    let mut decision_lines: Vec<&str> = Vec::new();
    let mut context_lines: Vec<&str> = Vec::new();

    for_each_adr_body_line(body, |line, meta| {
        let trimmed = line.trim();
        if !meta.in_fence && is_metadata_yaml_key(trimmed) {
            has_metadata_trailer = true;
        }
        if meta.in_fence
            || meta.in_steelman
            || meta.is_metadata_yaml
            || meta.is_non_decision_boilerplate
        {
            return true;
        }
        if let Some((hashes, _)) = parse_atx_heading(trimmed) {
            if hashes == 1 {
                in_context = false;
                return true;
            }
            if hashes == 2 {
                if meta.in_decision {
                    saw_decision_heading = true;
                    in_context = false;
                } else {
                    in_context = is_context_heading(trimmed);
                }
                return true;
            }
        }
        if trimmed.is_empty() || is_markdown_table_or_rule(trimmed) || is_horizontal_rule(trimmed) {
            return true;
        }
        if meta.in_decision {
            decision_lines.push(line);
        } else if in_context {
            context_lines.push(line);
        }
        true
    });

    if !saw_decision_heading || decision_lines.is_empty() {
        if has_metadata_trailer {
            return Cow::Owned(strip_node_metadata_headers(body));
        }
        return Cow::Borrowed(body);
    }

    let decision_budget = if context_lines.is_empty() {
        DECISION_PASSAGE_BUDGET_SOLO
    } else {
        DECISION_PASSAGE_BUDGET_WITH_CONTEXT
    };
    let decision_text = distill_decision_lines_for_passage(&decision_lines, decision_budget);
    if context_lines.is_empty() {
        return Cow::Owned(decision_text);
    }

    let used_tokens = estimate_bpe_tokens(&decision_text);
    let context_budget = COMBINED_DECISION_CONTEXT_TARGET_TOKENS
        .saturating_sub(used_tokens)
        .clamp(CONTEXT_PASSAGE_MIN_TOKENS, CONTEXT_PASSAGE_MAX_TOKENS);
    let context_joined = context_lines.join("\n");
    let context_slice = truncate_utf8_to_token_budget(context_joined.trim(), context_budget).trim();
    if context_slice.is_empty() {
        Cow::Owned(decision_text)
    } else {
        Cow::Owned(format!("{decision_text}\n{context_slice}"))
    }
}

/// Embed a node passage using [`build_node_passage_text`] while leaving raw
/// [`Embedder::embed_passage`] unchanged for non-node callers (U-Gate, parity, consolidation).
pub fn embed_node_passage(
    embedder: &dyn Embedder,
    node_type: NodeType,
    title: &str,
    body: &str,
) -> Vec<f32> {
    let passage = build_node_passage_text(node_type, body);
    embedder.embed_passage(title, passage.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_decision_and_plain_decision_bodies_pass_through_verbatim() {
        let rule_body = "Never interpolate raw SQL queries with format!.";
        assert!(matches!(
            build_node_passage_text(NodeType::Rule, rule_body),
            Cow::Borrowed(s) if s == rule_body
        ));
        assert!(matches!(
            build_node_passage_text(NodeType::Axiom, rule_body),
            Cow::Borrowed(s) if s == rule_body
        ));
        assert!(matches!(
            build_node_passage_text(NodeType::Convention, rule_body),
            Cow::Borrowed(s) if s == rule_body
        ));
        assert!(matches!(
            build_node_passage_text(NodeType::Gotcha, rule_body),
            Cow::Borrowed(s) if s == rule_body
        ));
        assert!(matches!(
            build_node_passage_text(NodeType::AntiPattern, rule_body),
            Cow::Borrowed(s) if s == rule_body
        ));

        let plain_decision = "sql safe parameterized queries only";
        assert!(matches!(
            build_node_passage_text(NodeType::Decision, plain_decision),
            Cow::Borrowed(s) if s == plain_decision
        ));
    }

    #[test]
    fn structured_decision_places_all_subsections_first_and_strips_boilerplate() {
        let long_context = "Historical background prose about unrelated migrations. ".repeat(60);
        let adr = format!(
            "# ADR-9999: Test Decision\n\n\
             - **Lifecycle:** Frontmatter tracked.\n\
             - **Scope boundary:** Zero SQLite schema migrations.\n\
               continued scope negation line\n\
             - **Steelman:** Confirmed.\n\n\
             ## Context\n\n{long_context}\n\n\
             ## Decision\n\n\
             ### 1. First Clause\n{}\n\n\
             ### 2. Second Clause\n{}\n\n\
             ### 3. Tail Clause\nBurn the one-time bootstrap nonce after 3 failed attempts and scrub #bootstrap= via replaceState.\n\n\
             ## Alternatives Considered\n\nRejected alternative prose.\n\n\
             ## Consequences\n\n- **Verification contract:**\n  1. Run unit tests.\n\n\
             ## Steelman Coverage\n\nSteelman rebuttal prose.\n\n\
             path_globs: [\"crates/foo/**\"]\nrisk_tags: [\"security\"]\n",
            "First section normative details about startup initialization. ".repeat(35),
            "Second section normative details about token framing. ".repeat(35),
        );

        let passage = build_node_passage_text(NodeType::Decision, &adr);
        assert!(passage.contains("First Clause"));
        assert!(passage.contains("Second Clause"));
        assert!(passage.contains("Tail Clause"));
        assert!(passage.contains("replaceState"));
        assert!(passage.contains("Historical background prose"));
        assert!(!passage.contains("Zero SQLite schema migrations"));
        assert!(!passage.contains("continued scope negation line"));
        assert!(!passage.contains("Rejected alternative prose"));
        assert!(!passage.contains("Run unit tests"));
        assert!(!passage.contains("Steelman rebuttal prose"));
        assert!(!passage.contains("path_globs:"));
        assert!(
            passage.find("First Clause").unwrap()
                < passage.find("Historical background prose").unwrap()
        );
    }

    #[test]
    fn in_decision_scope_boundary_preserved_heading_is_never_dropped() {
        let adr = "\
- **Scope boundary:** Unrelated future auth.json template tightening stays out of scope.\n\n\
## Decision\n\n\
2. **Credential Hygiene & Scope Boundary Preserved:** `OPENCODE_API_KEY` remains stripped by `SecretEnvSanitizer`.\n";

        let mut kept_lines = Vec::new();
        for_each_adr_body_line(adr, |line, meta| {
            if !meta.in_steelman && !meta.is_non_decision_boilerplate {
                kept_lines.push(line.to_string());
            }
            true
        });
        let joined = kept_lines.join("\n");
        assert!(!joined.contains("auth.json template tightening"));
        assert!(joined.contains("Credential Hygiene & Scope Boundary Preserved"));
        assert!(joined.contains("SecretEnvSanitizer"));
    }

    #[test]
    fn decision_final_section_strips_appended_metadata_trailers_and_handles_edges() {
        // 1. Two-section ADR where `## Decision` is the final heading and `md_sync` appends
        //    both inline and block-style `path_globs:` / `risk_tags:` trailers at EOF.
        let adr_inline = "\
## BAĞLAM\n\nLegacy daemon retries could collide on shared staging paths.\n\n\
## Decision\n\nUse per-writer exclusive temp files with O_NOFOLLOW.\n\n\
path_globs: [\"crates/cortex-core/src/rcu/**\"]\n\
risk_tags: [\"security\", \"one_way_door\"]\n";
        let passage_inline = build_node_passage_text(NodeType::Decision, adr_inline);
        assert!(passage_inline.contains("O_NOFOLLOW"));
        assert!(passage_inline.contains("Legacy daemon retries"));
        assert!(!passage_inline.contains("path_globs:"));
        assert!(!passage_inline.contains("risk_tags:"));
        assert!(!passage_inline.contains("crates/cortex-core/src/rcu/**"));

        let adr_block = "\
## Decision\n\nEnforce keyed MAC verification before loading snapshot frames.\n\n\
path_globs:\n  - crates/cortex-core/src/rcu/snapshot_codec.rs\n\
risk_tags:\n  - security\n";
        let passage_block = build_node_passage_text(NodeType::Decision, adr_block);
        assert!(passage_block.contains("keyed MAC verification"));
        assert!(!passage_block.contains("path_globs:"));
        assert!(!passage_block.contains("snapshot_codec.rs"));
        assert!(!passage_block.contains("risk_tags:"));

        // 2. Blank line after block-style `path_globs:` exits `in_meta_yaml` cleanly so a following
        //    `- **Scope boundary:**` bullet is still tagged `is_non_decision_boilerplate` (not shadowed),
        //    and closing fence delimiters report `in_fence = true` without cutting short boilerplate.
        let adr_edge = "\
path_globs:\n  - crates/foo/**\n\n\
- **Scope boundary:** Does NOT govern unrelated Redis clusters.\n\
  ```sh\n  echo ignored\n  ```\n\
  Still part of scope boundary exclusion.\n\n\
## Decision\n\nOnly SQLite snapshots are governed.\n";
        let mut saw_closing_fence_in_fence = false;
        let mut kept = Vec::new();
        for_each_adr_body_line(adr_edge, |line, meta| {
            if line.trim() == "```" {
                saw_closing_fence_in_fence = meta.in_fence;
            }
            if !meta.in_steelman && !meta.is_non_decision_boilerplate && !meta.is_metadata_yaml {
                kept.push(line.to_string());
            }
            true
        });
        assert!(saw_closing_fence_in_fence, "closing fence must report in_fence=true");
        let kept_joined = kept.join("\n");
        assert!(!kept_joined.contains("Redis clusters"));
        assert!(!kept_joined.contains("Still part of scope boundary exclusion"));
        assert!(kept_joined.contains("Only SQLite snapshots are governed."));
    }

    #[test]
    fn numbered_and_qualified_steelman_headings_excluded_and_h1_resets_section_state() {
        let adr = "\
## Decision\n\
### Sub-clause\n\
Keep parameterized queries everywhere.\n\n\
## 5. Steelman Coverage\n\
### Counter-thesis\n\
Numbered steelman rebuttal should stay excluded.\n\n\
## Steelman Review\n\
Qualified steelman review prose should stay excluded.\n\n\
# Follow-up Section\n\
Post-H1 body line after steelman reset.\n\n\
## Context\n\
Concise architectural background.\n";

        let passage = build_node_passage_text(NodeType::Decision, adr);
        assert!(passage.contains("Keep parameterized queries everywhere."));
        assert!(passage.contains("Concise architectural background."));
        assert!(!passage.contains("Numbered steelman rebuttal"));
        assert!(!passage.contains("Qualified steelman review prose"));

        let mut sub_clause_meta = None;
        let mut numbered_steelman_body_meta = None;
        let mut qualified_steelman_body_meta = None;
        let mut post_h1_meta = None;
        for_each_adr_body_line(adr, |line, meta| {
            let t = line.trim();
            if t == "### Sub-clause" {
                sub_clause_meta = Some(meta);
            } else if t.contains("Numbered steelman rebuttal") {
                numbered_steelman_body_meta = Some(meta);
            } else if t.contains("Qualified steelman review prose") {
                qualified_steelman_body_meta = Some(meta);
            } else if t.contains("Post-H1 body line") {
                post_h1_meta = Some(meta);
            }
            true
        });

        let sub = sub_clause_meta.expect("sub-clause line visited");
        assert!(sub.in_decision);
        assert!(sub.is_decision_h3);
        assert!(!sub.in_steelman);

        assert!(
            numbered_steelman_body_meta
                .expect("numbered steelman body")
                .in_steelman
        );
        assert!(
            qualified_steelman_body_meta
                .expect("qualified steelman body")
                .in_steelman
        );
        let after_h1 = post_h1_meta.expect("post-H1 line");
        assert!(!after_h1.in_steelman, "H1 must reset in_steelman");
        assert!(!after_h1.in_decision, "H1 must reset in_decision");

        // H1 also resets `in_decision` and `in_context`, and ATX closing hashes / tabs work.
        let decision_then_h1 = "## Decision ##\nClause one.\n##\tContext ##\nCtx keep.\n# New Root\nOutside context.\n";
        let mut outside_meta = None;
        for_each_adr_body_line(decision_then_h1, |line, meta| {
            if line.trim() == "Outside context." {
                outside_meta = Some(meta);
            }
            true
        });
        assert!(!outside_meta.expect("outside line").in_decision);
        let p_h1 = build_node_passage_text(NodeType::Decision, decision_then_h1);
        assert!(p_h1.contains("Clause one."), "{p_h1}");
        assert!(p_h1.contains("Ctx keep."), "{p_h1}");
        assert!(!p_h1.contains("Outside context."), "{p_h1}");
    }
}
