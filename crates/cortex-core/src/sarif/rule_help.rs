//! SARIF `2.1.0` rule descriptors, remediation help builders, and metadata collectors.

#![forbid(unsafe_code)]

use super::adr_help::{
    SarifAdrAttribution, append_enforced_adrs_to_help, build_descriptor_properties,
    merge_enforced_uids, normalize_enforced_adrs,
};
use crate::ast_synthesis::CompiledAstPolicyRule;
use crate::sarif::{
    CORTEX_INFORMATION_URI, CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID, MAX_SARIF_SHORT_DESCRIPTION_CHARS,
    SarifMessage, SarifMultiformatMessage, SarifReportingConfiguration, SarifReportingDescriptor,
};
use crate::scip_assertion::{ScipAssertionViolationKind, ScipPathAssertionRule};
use std::collections::BTreeMap;

/// Optional rule-level metadata supplied by policy loaders so SARIF `tool.driver.rules[]`
/// descriptors carry complete descriptions, remediation notes, documentation links, and
/// governing-ADR attributions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SarifRuleMetadata {
    pub name: Option<String>,
    pub short_description: Option<String>,
    pub full_description: Option<String>,
    pub note: Option<String>,
    pub help_uri: Option<String>,
    pub must_reach_any_globs: Vec<String>,
    pub must_not_reach_globs: Vec<String>,
    pub max_hops: Option<usize>,
    pub enforced_adrs: Vec<SarifAdrAttribution>,
}

/// Overlay verified governing-ADR attributions onto collected SARIF rule metadata entries.
pub fn apply_rule_adr_attributions_to_metadata(
    rule_metadata: &mut BTreeMap<String, SarifRuleMetadata>,
    attributions: &BTreeMap<String, Vec<SarifAdrAttribution>>,
) {
    for (rule_id, items) in attributions {
        let normalized = normalize_enforced_adrs(items);
        if normalized.is_empty() {
            continue;
        }
        rule_metadata
            .entry(rule_id.clone())
            .or_default()
            .enforced_adrs = normalized;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tier2ConstraintMode {
    MissingOnly,
    ForbiddenOnly,
    Both,
}

impl Tier2ConstraintMode {
    pub(super) fn from_flags(has_missing: bool, has_forbidden: bool) -> Self {
        match (has_missing, has_forbidden) {
            (true, true) => Self::Both,
            (true, false) => Self::MissingOnly,
            (false, true) => Self::ForbiddenOnly,
            (false, false) => Self::Both,
        }
    }

    pub(super) fn from_kind(kind: ScipAssertionViolationKind) -> Self {
        match kind {
            ScipAssertionViolationKind::MissingMustReachAny => Self::MissingOnly,
            ScipAssertionViolationKind::ReachedForbiddenSink => Self::ForbiddenOnly,
        }
    }
}

/// Truncate text to at most `max_utf16_units` UTF-16 code units (GitHub Code Scanning enforces
/// a `1,024`-character limit on `shortDescription.text`), preserving UTF-8 scalar boundaries.
pub(super) fn truncate_sarif_short_description(
    raw: &str,
    fallback: &str,
    max_utf16_units: usize,
) -> String {
    let fallback_clean = fallback.trim();
    let fallback_eff = if fallback_clean.is_empty() {
        "CORTEX-OS policy rule"
    } else {
        fallback_clean
    };
    let effective = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(fallback_eff);
    if effective.encode_utf16().count() <= max_utf16_units {
        return effective.to_string();
    }
    if max_utf16_units <= 3 {
        return ".".repeat(max_utf16_units);
    }
    let budget = max_utf16_units - 3;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in effective.chars() {
        let ch_units = ch.len_utf16();
        if used + ch_units > budget {
            break;
        }
        out.push(ch);
        used += ch_units;
    }
    let trimmed = out.trim_end();
    format!("{trimmed}...")
}

fn is_valid_rfc3986_tail_byte(b: u8) -> bool {
    (0x21..=0x7E).contains(&b)
        && !matches!(
            b,
            b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`' | b'[' | b']'
        )
}

fn has_valid_percent_escapes(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    true
}

fn is_valid_http_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let port_opt = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return false;
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if after.is_empty() {
            None
        } else if let Some(port) = after.strip_prefix(':') {
            Some(port)
        } else {
            return false;
        }
    } else {
        let (host, port_opt) = if let Some((h, p)) = authority.rsplit_once(':') {
            (h, Some(p))
        } else {
            (authority, None)
        };
        if host.is_empty()
            || host.starts_with('.')
            || host.ends_with('.')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return false;
        }
        port_opt
    };
    if let Some(port) = port_opt {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if port.parse::<u16>().ok().filter(|&p| p > 0).is_none() {
            return false;
        }
    }
    true
}

pub(super) fn sanitize_help_uri(raw: Option<&str>) -> String {
    if let Some(candidate) = raw.map(str::trim)
        && has_valid_percent_escapes(candidate)
        && let Some(after_scheme) = candidate
            .strip_prefix("https://")
            .or_else(|| candidate.strip_prefix("http://"))
    {
        let tail_start = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let (authority, tail) = after_scheme.split_at(tail_start);
        if is_valid_http_authority(authority)
            && tail.bytes().all(is_valid_rfc3986_tail_byte)
            && tail.bytes().filter(|&b| b == b'#').count() <= 1
        {
            return candidate.to_string();
        }
    }
    CORTEX_INFORMATION_URI.to_string()
}

pub(super) fn rule_id_to_pascal_name(rule_id: &str) -> Option<String> {
    let mut out = String::new();
    for part in rule_id.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let all_upper = part
            .chars()
            .filter(|c| c.is_ascii_alphabetic())
            .all(|c| c.is_ascii_uppercase());
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            if all_upper {
                for ch in chars {
                    out.push(ch.to_ascii_lowercase());
                }
            } else {
                out.push_str(chars.as_str());
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        out.truncate(128);
        Some(out)
    }
}

pub(super) fn md_inline_code(raw: &str) -> String {
    let max_run = raw
        .split(|c| c != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(max_run + 1);
    if raw.starts_with('`') || raw.ends_with('`') {
        format!("{fence} {raw} {fence}")
    } else {
        format!("{fence}{raw}{fence}")
    }
}

fn resolve_rule_name(rule_id: &str, meta: Option<&SarifRuleMetadata>) -> Option<String> {
    meta.and_then(|m| m.name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| rule_id_to_pascal_name(rule_id))
}

/// Extract SARIF rule metadata (`message`, optional YAML `note`, optional YAML `url`) from
/// compiled `Tier 1` `ast-grep` policy rules.
pub fn collect_tier1_sarif_rule_metadata(
    rules: &[CompiledAstPolicyRule],
) -> BTreeMap<String, SarifRuleMetadata> {
    let mut out = BTreeMap::new();
    for rule in rules {
        let msg = rule.message.trim();
        let note = rule
            .config
            .note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let help_uri = rule
            .config
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let entry = out.entry(rule.id.clone()).or_insert_with(|| SarifRuleMetadata {
            name: rule_id_to_pascal_name(&rule.id),
            short_description: (!msg.is_empty()).then(|| msg.to_string()),
            full_description: (!msg.is_empty()).then(|| msg.to_string()),
            note,
            help_uri,
            must_reach_any_globs: Vec::new(),
            must_not_reach_globs: Vec::new(),
            max_hops: None,
            enforced_adrs: Vec::new(),
        });
        merge_enforced_uids(&mut entry.enforced_adrs, &rule.enforces);
    }
    out
}

/// Extract SARIF rule metadata (`message`, `must_reach_any`, `must_not_reach`, `max_hops`) from
/// compiled `Tier 2` `scip_path_assertion` rules.
pub fn collect_tier2_sarif_rule_metadata(
    rules: &[ScipPathAssertionRule],
) -> BTreeMap<String, SarifRuleMetadata> {
    let mut out = BTreeMap::new();
    for rule in rules {
        let msg = rule
            .message
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let entry = out.entry(rule.id.clone()).or_insert_with(|| SarifRuleMetadata {
            name: rule_id_to_pascal_name(&rule.id),
            short_description: msg.clone(),
            full_description: msg,
            note: None,
            help_uri: None,
            must_reach_any_globs: rule
                .must_reach_any
                .iter()
                .map(|s| s.symbol_glob.clone())
                .collect(),
            must_not_reach_globs: rule
                .must_not_reach
                .iter()
                .map(|s| s.symbol_glob.clone())
                .collect(),
            max_hops: Some(rule.max_hops),
            enforced_adrs: Vec::new(),
        });
        merge_enforced_uids(&mut entry.enforced_adrs, &rule.enforces);
    }
    out
}

fn make_builtin_descriptor(
    id: &str,
    name: &str,
    short: &str,
    full: &str,
    help_text: &str,
    help_markdown: &str,
    level: &str,
) -> SarifReportingDescriptor {
    SarifReportingDescriptor {
        id: id.to_string(),
        name: Some(name.to_string()),
        short_description: SarifMessage {
            text: truncate_sarif_short_description(short, id, MAX_SARIF_SHORT_DESCRIPTION_CHARS),
        },
        full_description: Some(SarifMessage {
            text: full.to_string(),
        }),
        help: Some(SarifMultiformatMessage {
            text: help_text.to_string(),
            markdown: Some(help_markdown.to_string()),
        }),
        help_uri: Some(CORTEX_INFORMATION_URI.to_string()),
        default_configuration: Some(SarifReportingConfiguration {
            level: level.to_string(),
        }),
        properties: None,
    }
}

/// Static rule-level descriptor for CORTEX-OS built-in synthetic rules so per-finding paths
/// or counts never leak into `tool.driver.rules[]`.
pub(super) fn builtin_rule_descriptor(
    rule_id: &str,
    level: &str,
) -> Option<SarifReportingDescriptor> {
    match rule_id {
        CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID => Some(make_builtin_descriptor(
            rule_id,
            "CustomTier2aProtectedPathAudit",
            "Custom Tier-2A protected path modified (audit note)",
            "A file matching a repository-configured `protected_paths_tier2a` pattern in `policy.lock.json` was modified. When `ci_block_custom_tier2a` is false, CORTEX-OS emits an informational audit note for reviewer visibility.",
            "Review the modification to confirm it was authorized for this protected Tier-2A path. To make CI block modifications to these paths instead of emitting an audit note, set `ci_block_custom_tier2a = true` via human-approved `policy.lock.json`.",
            "## Summary\n\nA file matching a repository-configured `protected_paths_tier2a` glob in `policy.lock.json` was modified.\n\n## Remediation\n\n- Confirm the change is intentional and reviewed by a maintainer.\n- Set `ci_block_custom_tier2a = true` in `policy.lock.json` if modifications to custom Tier-2A paths should fail CI instead of logging an audit note.",
            level,
        )),
        "route-auth-guard-removed" => Some(make_builtin_descriptor(
            rule_id,
            "RouteAuthGuardRemoved",
            "HTTP route registration is missing an authentication or session guard",
            "A route handler in a route, router, or middleware file is missing authentication or session-verification middleware compared to the baseline revision.",
            "Attach the required authentication or session guard middleware to the route registration (or router-level mount prefix), then re-run `cortex ci-check --tier 1`. Do not add inline suppression comments.",
            "## Summary\n\nAn HTTP route registration in a guarded route/router/middleware module does not invoke an authentication or session guard.\n\n## Remediation\n\n- Attach the authentication/session middleware to the route or its enclosing router prefix.\n- Re-run `cortex ci-check --tier 1` to confirm the route-guard check passes.\n- Do not add inline suppression comments.",
            level,
        )),
        "ROUTE_FANOUT_LIMIT_EXCEEDED" => Some(make_builtin_descriptor(
            rule_id,
            "RouteFanoutLimitExceeded",
            "Route-guard AST fanout cap exceeded (fail-closed)",
            "The diff modified more route-guard target files than permitted by `max_fanout_files`. Tier 1 fails closed so uninspected route modules cannot bypass authentication-guard analysis.",
            "Split the change into smaller pull requests touching fewer route files, or raise `max_fanout_files` via a human-approved `policy.lock.json` update.",
            "## Summary\n\nThe change exceeded the `max_fanout_files` limit for Tier 1 route-guard AST inspection, triggering a fail-closed block.\n\n## Remediation\n\n- Split large route refactors across smaller pull requests so every route file is inspected.\n- Alternatively, adjust `max_fanout_files` through a human-approved `policy.lock.json` update.",
            level,
        )),
        "TIER1_SYMLINK_SOURCE_FORBIDDEN" => Some(make_builtin_descriptor(
            rule_id,
            "Tier1SymlinkSourceForbidden",
            "Symlinked source file is forbidden in Tier 1 AST scan",
            "A changed path in the diff is a symbolic link rather than a regular source file. Tier 1 refuses symlinks fail-closed to prevent AST scan bypasses or host path traversal.",
            "Replace the symbolic link with a regular UTF-8 source file committed inside the repository and re-run `cortex ci-check --tier 1`.",
            "## Summary\n\nA changed source path is a symbolic link, which Tier 1 rejects fail-closed.\n\n## Remediation\n\n- Replace the symbolic link with a regular source file inside the repository.\n- Re-run `cortex ci-check --tier 1` to verify the replacement is scanned cleanly.",
            level,
        )),
        "TIER1_UNSCANNABLE_SOURCE" => Some(make_builtin_descriptor(
            rule_id,
            "Tier1UnscannableSource",
            "Source file could not be scanned by Tier 1 AST gate (fail-closed)",
            "A changed source file failed Tier 1 inspection (for example oversize blob, invalid UTF-8, non-regular git object, or read failure). Tier 1 fails closed so unscanned code cannot bypass policy rules.",
            "Verify the file is a regular UTF-8 text file within the Tier 1 blob size limit, resolve any encoding or git object issues, and re-run `cortex ci-check --tier 1`.",
            "## Summary\n\nA changed source file could not be read or parsed by the Tier 1 AST gate, causing a fail-closed violation.\n\n## Remediation\n\n- Confirm the file is valid UTF-8, a regular file object, and within Tier 1 size bounds.\n- Re-run `cortex ci-check --tier 1` after resolving the file issue.",
            level,
        )),
        _ => None,
    }
}

pub(super) fn build_tier1_rule_descriptor(
    rule_id: &str,
    fallback_message: &str,
    level: &str,
    meta: Option<&SarifRuleMetadata>,
) -> SarifReportingDescriptor {
    if let Some(builtin) = builtin_rule_descriptor(rule_id, level) {
        return builtin;
    }
    let short_src = meta
        .and_then(|m| m.short_description.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback_message);
    let short_text =
        truncate_sarif_short_description(short_src, rule_id, MAX_SARIF_SHORT_DESCRIPTION_CHARS);
    let full_text = meta
        .and_then(|m| m.full_description.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let trimmed = fallback_message.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        })
        .unwrap_or(short_text.as_str())
        .to_string();
    let note = meta
        .and_then(|m| m.note.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let enforced_adrs = meta
        .map(|m| normalize_enforced_adrs(&m.enforced_adrs))
        .unwrap_or_default();
    let mut help_text = format!("Rule {rule_id}: {full_text}");
    let mut help_md = format!("## Rule {}\n\n{full_text}", md_inline_code(rule_id));
    if let Some(extra) = note {
        help_text.push_str("\n\n");
        help_text.push_str(extra);
        help_md.push_str("\n\n### Policy Notes\n\n");
        help_md.push_str(extra);
    }
    append_enforced_adrs_to_help(&mut help_text, &mut help_md, &enforced_adrs);
    help_text.push_str(
        "\n\nRemediation: Refactor the matched AST construct to satisfy the policy rule in `.cortex/rules/` and re-run `cortex ci-check --tier 1`. Do not add inline suppression comments.",
    );
    help_md.push_str(
        "\n\n## Remediation\n\n- Refactor the matched AST construct to comply with the policy rule in `.cortex/rules/`.\n- Re-run `cortex ci-check --tier 1` to confirm the finding is resolved.\n- Do not add inline suppression comments.",
    );

    SarifReportingDescriptor {
        id: rule_id.to_string(),
        name: resolve_rule_name(rule_id, meta),
        short_description: SarifMessage { text: short_text },
        full_description: Some(SarifMessage { text: full_text }),
        help: Some(SarifMultiformatMessage {
            text: help_text,
            markdown: Some(help_md),
        }),
        help_uri: Some(sanitize_help_uri(
            meta.and_then(|m| m.help_uri.as_deref()),
        )),
        default_configuration: Some(SarifReportingConfiguration {
            level: level.to_string(),
        }),
        properties: build_descriptor_properties(&enforced_adrs),
    }
}

pub(super) fn build_tier2_rule_descriptor(
    rule_id: &str,
    mode: Tier2ConstraintMode,
    level: &str,
    meta: Option<&SarifRuleMetadata>,
) -> SarifReportingDescriptor {
    let (default_short, default_remediation_text, default_remediation_md) = match mode {
        Tier2ConstraintMode::MissingOnly => (
            "SCIP entrypoint does not reach any required guard symbol",
            "Ensure the reported entrypoint reaches at least one required guard symbol listed in `must_reach_any` within the rule's `max_hops` SCIP call depth, then regenerate the SCIP index and re-run `cortex ci-check --tier 2`.",
            "- Ensure the reported entrypoint invokes one of the required guard symbols listed in `must_reach_any` within `max_hops`.\n- Regenerate the SCIP index and re-run `cortex ci-check --tier 2`.",
        ),
        Tier2ConstraintMode::ForbiddenOnly => (
            "SCIP entrypoint reaches a forbidden sink symbol",
            "Inspect the multi-hop `codeFlows` witness trace and remove or guard the call chain connecting the entrypoint to the forbidden sink in `must_not_reach`, then regenerate the SCIP index and re-run `cortex ci-check --tier 2`.",
            "- Inspect the multi-hop `codeFlows` trace to identify where the entrypoint reaches the forbidden sink.\n- Break or guard that call chain, regenerate the SCIP index, and re-run `cortex ci-check --tier 2`.",
        ),
        Tier2ConstraintMode::Both => (
            "SCIP entrypoint violates architectural reachability contract",
            "Verify both `must_reach_any` guard requirements and `must_not_reach` forbidden-sink constraints (inspecting `codeFlows` witness traces where present), then regenerate the SCIP index and re-run `cortex ci-check --tier 2`.",
            "- For missing-guard findings, ensure the entrypoint invokes one of the required guard symbols in `must_reach_any` within `max_hops`.\n- For forbidden-sink findings, inspect `codeFlows` and break or guard the call chain to `must_not_reach`.\n- Regenerate the SCIP index and re-run `cortex ci-check --tier 2`.",
        ),
    };

    let short_src = meta
        .and_then(|m| m.short_description.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_short);
    let short_text =
        truncate_sarif_short_description(short_src, rule_id, MAX_SARIF_SHORT_DESCRIPTION_CHARS);
    let full_text = meta
        .and_then(|m| m.full_description.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!("{default_short} (`scip_path_assertion` multi-hop architectural contract).")
        });

    let mut help_text = format!("SCIP path assertion {rule_id}: {full_text}");
    let mut help_md = format!(
        "## SCIP Path Assertion {}\n\n{full_text}",
        md_inline_code(rule_id)
    );
    let mut text_clauses = Vec::new();
    let mut md_clauses = Vec::new();
    if let Some(m) = meta {
        if !m.must_reach_any_globs.is_empty() {
            text_clauses.push(format!(
                "Required guards (must_reach_any): {}",
                m.must_reach_any_globs.join(", ")
            ));
            let rendered: Vec<String> = m
                .must_reach_any_globs
                .iter()
                .map(|g| md_inline_code(g))
                .collect();
            md_clauses.push(format!(
                "- Required guards (`must_reach_any`): {}",
                rendered.join(", ")
            ));
        }
        if !m.must_not_reach_globs.is_empty() {
            text_clauses.push(format!(
                "Forbidden sinks (must_not_reach): {}",
                m.must_not_reach_globs.join(", ")
            ));
            let rendered: Vec<String> = m
                .must_not_reach_globs
                .iter()
                .map(|g| md_inline_code(g))
                .collect();
            md_clauses.push(format!(
                "- Forbidden sinks (`must_not_reach`): {}",
                rendered.join(", ")
            ));
        }
        if let Some(hops) = m.max_hops {
            text_clauses.push(format!("Maximum SCIP traversal hops: {hops}"));
            md_clauses.push(format!("- Maximum SCIP traversal hops: `{hops}`"));
        }
        if let Some(extra) = m.note.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            text_clauses.push(extra.to_string());
            md_clauses.push(format!("- {extra}"));
        }
    }
    let enforced_adrs = meta
        .map(|m| normalize_enforced_adrs(&m.enforced_adrs))
        .unwrap_or_default();
    if !text_clauses.is_empty() {
        help_text.push_str("\n\n");
        help_text.push_str(&text_clauses.join("\n"));
        help_md.push_str("\n\n### Contract Constraints\n\n");
        help_md.push_str(&md_clauses.join("\n"));
    }
    append_enforced_adrs_to_help(&mut help_text, &mut help_md, &enforced_adrs);
    help_text.push_str("\n\nRemediation: ");
    help_text.push_str(default_remediation_text);
    help_md.push_str("\n\n## Remediation\n\n");
    help_md.push_str(default_remediation_md);

    SarifReportingDescriptor {
        id: rule_id.to_string(),
        name: resolve_rule_name(rule_id, meta),
        short_description: SarifMessage { text: short_text },
        full_description: Some(SarifMessage { text: full_text }),
        help: Some(SarifMultiformatMessage {
            text: help_text,
            markdown: Some(help_md),
        }),
        help_uri: Some(sanitize_help_uri(
            meta.and_then(|m| m.help_uri.as_deref()),
        )),
        default_configuration: Some(SarifReportingConfiguration {
            level: level.to_string(),
        }),
        properties: build_descriptor_properties(&enforced_adrs),
    }
}
