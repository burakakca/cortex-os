//! Deterministic zero-dependency TOML parser for `_genesis/maintainers.toml`.

#![forbid(unsafe_code)]

use super::types::{
    ApprovalPolicy, MAX_APPROVAL_POLICIES, MAX_MAINTAINERS_TOML_BYTES, MAX_POLICY_LIST_ITEMS,
    MaintainerEntry, MaintainersRegistry, is_valid_maintainer_id, is_valid_pubkey,
    parse_canonical_ssh_pubkey, validate_non_blank_token, validate_scope_or_path_glob,
};
use std::collections::HashSet;

fn strip_toml_comment(line: &str) -> &str {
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
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn decode_toml_double_quoted(inner: &str) -> Result<String, String> {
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
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return Err("unterminated escape in TOML string".to_string()),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_toml_string_val(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        decode_toml_double_quoted(&t[1..t.len() - 1])
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        Ok(t[1..t.len() - 1].to_string())
    } else if !t.is_empty() && !t.starts_with('[') && !t.contains(char::is_whitespace) {
        Ok(t.to_string())
    } else {
        Err(format!("invalid TOML string value: `{t}`"))
    }
}

fn find_unquoted_array_end(buf: &str, key: &str, start_line: usize) -> Result<Option<usize>, String> {
    if !buf.starts_with('[') {
        return Err(format!(
            "expected TOML string array `[...]` for `{key}` at line {start_line}"
        ));
    }
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in buf.char_indices().skip(1) {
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
        } else if ch == '[' {
            return Err(format!(
                "nested array not permitted in `{key}` at line {start_line}"
            ));
        } else if ch == ']' {
            let tail = buf[idx + 1..].trim();
            if !tail.is_empty() {
                return Err(format!(
                    "unexpected trailing tokens `{tail}` after `]` in `{key}` at line {start_line}"
                ));
            }
            return Ok(Some(idx));
        }
    }
    if in_double || in_single {
        return Err(format!(
            "unterminated string literal in `{key}` array at line {start_line}"
        ));
    }
    Ok(None)
}

fn parse_toml_string_array_inner(
    inner: &str,
    key: &str,
    start_line: usize,
) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    let mut pos = 0usize;
    let bytes = inner.as_bytes();
    let len = bytes.len();

    while pos < len {
        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        let quote = bytes[pos];
        if quote != b'"' && quote != b'\'' {
            return Err(format!(
                "expected quoted string item in `{key}` array at line {start_line}"
            ));
        }
        let str_start = pos + 1;
        pos = str_start;
        let mut found_end = false;
        let mut escaped = false;
        while pos < len {
            let b = bytes[pos];
            if quote == b'"' {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    found_end = true;
                    break;
                }
            } else if b == b'\'' {
                found_end = true;
                break;
            }
            pos += 1;
        }
        if !found_end {
            return Err(format!(
                "unterminated string item in `{key}` array at line {start_line}"
            ));
        }
        let raw_inner = &inner[str_start..pos];
        pos += 1; // consume closing quote
        let val = if quote == b'"' {
            decode_toml_double_quoted(raw_inner)?
        } else {
            raw_inner.to_string()
        };
        if items.len() >= MAX_POLICY_LIST_ITEMS {
            return Err(format!(
                "`{key}` exceeds maximum {MAX_POLICY_LIST_ITEMS} items at line {start_line}"
            ));
        }
        items.push(val);

        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        if bytes[pos] != b',' {
            return Err(format!(
                "expected `,` or `]` after item in `{key}` array at line {start_line}"
            ));
        }
        pos += 1; // consume comma (trailing comma permitted)
    }

    Ok(items)
}

fn collect_toml_string_array(
    lines: &[&str],
    line_idx: &mut usize,
    v_raw: &str,
    key: &str,
) -> Result<Vec<String>, String> {
    let start_line = *line_idx + 1;
    let v_trimmed = v_raw.trim();
    if !v_trimmed.starts_with('[') {
        return Err(format!(
            "expected TOML string array `[...]` for `{key}` at line {start_line}"
        ));
    }
    let mut buf = v_trimmed.to_string();
    loop {
        if let Some(end_idx) = find_unquoted_array_end(&buf, key, start_line)? {
            return parse_toml_string_array_inner(&buf[1..end_idx], key, start_line);
        }
        if *line_idx + 1 >= lines.len() {
            return Err(format!(
                "unterminated TOML array `[...]` for `{key}` starting at line {start_line}"
            ));
        }
        *line_idx += 1;
        let next_clean = strip_toml_comment(lines[*line_idx]).trim();
        if !next_clean.is_empty() {
            buf.push('\n');
            buf.push_str(next_clean);
        }
    }
}

#[derive(Default)]
struct DraftMaintainer {
    id: String,
    name: String,
    role: String,
    pubkey: String,
    revoked_after: Option<String>,
    scopes: Option<Vec<String>>,
    seen_keys: HashSet<String>,
}

#[derive(Default)]
struct DraftApprovalPolicy {
    name: String,
    path_globs: Vec<String>,
    risk_tags: Vec<String>,
    min_quorum: Option<usize>,
    required_roles: Vec<String>,
    veto_roles: Vec<String>,
    seen_keys: HashSet<String>,
}

enum ParseSection {
    TopLevel,
    Maintainer(DraftMaintainer),
    ApprovalPolicy(DraftApprovalPolicy),
}

impl MaintainersRegistry {
    /// Deterministic zero-dependency parser for `_genesis/maintainers.toml` (`[[maintainers]]`
    /// and optional `[[approval_policies]]`, fail-closed on unknown tables/keys/malformed bounds).
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_MAINTAINERS_TOML_BYTES {
            return Err(format!(
                "maintainers.toml exceeds {MAX_MAINTAINERS_TOML_BYTES} bytes limit"
            ));
        }

        let mut maintainers = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut approval_policies = Vec::new();
        let mut seen_policy_names = HashSet::new();
        let mut seen_top_keys = HashSet::new();
        let mut quorum_two_way_door = None;
        let mut quorum_one_way_door = None;
        let mut section = ParseSection::TopLevel;

        let flush_section = |sec: &mut ParseSection,
                             out_maint: &mut Vec<MaintainerEntry>,
                             seen_m: &mut HashSet<String>,
                             out_pol: &mut Vec<ApprovalPolicy>,
                             seen_p: &mut HashSet<String>|
         -> Result<(), String> {
            match std::mem::replace(sec, ParseSection::TopLevel) {
                ParseSection::TopLevel => Ok(()),
                ParseSection::Maintainer(draft) => {
                    if !is_valid_maintainer_id(&draft.id) {
                        return Err(format!("invalid or missing maintainer `id`: `{}`", draft.id));
                    }
                    if !seen_m.insert(draft.id.clone()) {
                        return Err(format!(
                            "duplicate maintainer `id` in maintainers.toml: `{}`",
                            draft.id
                        ));
                    }
                    if !is_valid_pubkey(&draft.pubkey) {
                        return Err(format!(
                            "unsupported or malformed `pubkey` for maintainer `{}`",
                            draft.id
                        ));
                    }
                    let canonical_pk = match parse_canonical_ssh_pubkey(&draft.pubkey) {
                        Some((kt, kb)) => format!("{kt} {kb}"),
                        None => draft.pubkey.trim().to_string(),
                    };
                    let role_clean = if draft.role.trim().is_empty() {
                        "maintainer".to_string()
                    } else {
                        validate_non_blank_token(&draft.role, "role")?
                    };
                    let scopes = match draft.scopes {
                        None => Vec::new(),
                        Some(raw_scopes) => {
                            if raw_scopes.is_empty() {
                                return Err(format!(
                                    "explicit empty `scopes = []` is not permitted for maintainer `{}` (omit `scopes` for global scope)",
                                    draft.id
                                ));
                            }
                            if raw_scopes.len() > MAX_POLICY_LIST_ITEMS {
                                return Err(format!(
                                    "`scopes` for maintainer `{}` exceeds {MAX_POLICY_LIST_ITEMS} items",
                                    draft.id
                                ));
                            }
                            let mut validated = Vec::with_capacity(raw_scopes.len());
                            for s in raw_scopes {
                                validated.push(validate_scope_or_path_glob(&s, "scopes")?);
                            }
                            validated
                        }
                    };
                    out_maint.push(MaintainerEntry {
                        name: if draft.name.is_empty() {
                            draft.id.clone()
                        } else {
                            draft.name
                        },
                        role: role_clean,
                        id: draft.id,
                        pubkey: canonical_pk,
                        revoked_after: draft.revoked_after.filter(|s| !s.trim().is_empty()),
                        scopes,
                    });
                    Ok(())
                }
                ParseSection::ApprovalPolicy(draft) => {
                    if out_pol.len() >= MAX_APPROVAL_POLICIES {
                        return Err(format!(
                            "`[[approval_policies]]` exceeds maximum {MAX_APPROVAL_POLICIES} policies"
                        ));
                    }
                    let name = validate_non_blank_token(&draft.name, "approval_policies.name")?;
                    if !seen_p.insert(name.clone()) {
                        return Err(format!(
                            "duplicate `[[approval_policies]]` name in maintainers.toml: `{name}`"
                        ));
                    }
                    let mut path_globs = Vec::with_capacity(draft.path_globs.len());
                    for g in draft.path_globs {
                        path_globs.push(validate_scope_or_path_glob(
                            &g,
                            "approval_policies.path_globs",
                        )?);
                    }
                    let mut risk_tags = Vec::with_capacity(draft.risk_tags.len());
                    for t in draft.risk_tags {
                        risk_tags.push(validate_non_blank_token(&t, "approval_policies.risk_tags")?);
                    }
                    let mut required_roles = Vec::with_capacity(draft.required_roles.len());
                    for r in draft.required_roles {
                        required_roles.push(validate_non_blank_token(
                            &r,
                            "approval_policies.required_roles",
                        )?);
                    }
                    let mut veto_roles = Vec::with_capacity(draft.veto_roles.len());
                    for r in draft.veto_roles {
                        veto_roles.push(validate_non_blank_token(
                            &r,
                            "approval_policies.veto_roles",
                        )?);
                    }
                    if draft.min_quorum == Some(0) {
                        return Err(format!(
                            "`min_quorum = 0` is not permitted in [[approval_policies]] `{name}`"
                        ));
                    }
                    out_pol.push(ApprovalPolicy {
                        name,
                        path_globs,
                        risk_tags,
                        min_quorum: draft.min_quorum,
                        required_roles,
                        veto_roles,
                    });
                    Ok(())
                }
            }
        };

        let lines: Vec<&str> = raw.lines().collect();
        let mut idx = 0usize;
        while idx < lines.len() {
            let line_no = idx + 1;
            let clean = strip_toml_comment(lines[idx]).trim();
            if clean.is_empty() {
                idx += 1;
                continue;
            }
            if clean == "[[maintainers]]" {
                flush_section(
                    &mut section,
                    &mut maintainers,
                    &mut seen_ids,
                    &mut approval_policies,
                    &mut seen_policy_names,
                )?;
                section = ParseSection::Maintainer(DraftMaintainer::default());
                idx += 1;
                continue;
            }
            if clean == "[[approval_policies]]" {
                flush_section(
                    &mut section,
                    &mut maintainers,
                    &mut seen_ids,
                    &mut approval_policies,
                    &mut seen_policy_names,
                )?;
                section = ParseSection::ApprovalPolicy(DraftApprovalPolicy::default());
                idx += 1;
                continue;
            }
            if clean.starts_with('[') {
                return Err(format!(
                    "unsupported TOML table header at line {line_no}: `{clean}` (only `[[maintainers]]` and `[[approval_policies]]` are allowed)"
                ));
            }
            let Some((k_raw, v_raw)) = clean.split_once('=') else {
                return Err(format!("expected `key = value` at line {line_no}: `{clean}`"));
            };
            let key = k_raw.trim();

            match &mut section {
                ParseSection::TopLevel => {
                    if !seen_top_keys.insert(key.to_string()) {
                        return Err(format!(
                            "duplicate top-level key `{key}` in maintainers.toml at line {line_no}"
                        ));
                    }
                    match key {
                        "version" => {
                            let val_str = parse_toml_string_val(v_raw)?;
                            let _ = validate_non_blank_token(&val_str, "version")?;
                        }
                        "quorum_two_way_door" | "quorum_one_way_door" => {
                            let val_str = parse_toml_string_val(v_raw)?;
                            let q = val_str.parse::<usize>().map_err(|_| {
                                format!("invalid `{key}` at line {line_no}: `{val_str}`")
                            })?;
                            if q == 0 {
                                return Err(format!(
                                    "`{key} = 0` is not permitted at line {line_no} (must be >= 1)"
                                ));
                            }
                            if key == "quorum_two_way_door" {
                                quorum_two_way_door = Some(q);
                            } else {
                                quorum_one_way_door = Some(q);
                            }
                        }
                        "quorum" => {
                            return Err(format!(
                                "unknown top-level key `quorum` at line {line_no}; replace with `quorum_two_way_door` and/or `quorum_one_way_door`"
                            ));
                        }
                        other => {
                            return Err(format!(
                                "unknown top-level key `{other}` in maintainers.toml at line {line_no} (allowed: `version`, `quorum_two_way_door`, `quorum_one_way_door`)"
                            ));
                        }
                    }
                }
                ParseSection::Maintainer(draft) => {
                    if !draft.seen_keys.insert(key.to_string()) {
                        return Err(format!(
                            "duplicate key `{key}` in [[maintainers]] at line {line_no}"
                        ));
                    }
                    match key {
                        "id" => draft.id = parse_toml_string_val(v_raw)?,
                        "name" => draft.name = parse_toml_string_val(v_raw)?,
                        "role" => draft.role = parse_toml_string_val(v_raw)?,
                        "pubkey" => draft.pubkey = parse_toml_string_val(v_raw)?,
                        "revoked_after" => draft.revoked_after = Some(parse_toml_string_val(v_raw)?),
                        "scopes" => {
                            draft.scopes =
                                Some(collect_toml_string_array(&lines, &mut idx, v_raw, "scopes")?);
                        }
                        other => {
                            return Err(format!(
                                "unknown key `{other}` in [[maintainers]] at line {line_no}"
                            ));
                        }
                    }
                }
                ParseSection::ApprovalPolicy(draft) => {
                    if !draft.seen_keys.insert(key.to_string()) {
                        return Err(format!(
                            "duplicate key `{key}` in [[approval_policies]] at line {line_no}"
                        ));
                    }
                    match key {
                        "name" => draft.name = parse_toml_string_val(v_raw)?,
                        "path_globs" => {
                            draft.path_globs = collect_toml_string_array(
                                &lines,
                                &mut idx,
                                v_raw,
                                "path_globs",
                            )?;
                        }
                        "risk_tags" => {
                            draft.risk_tags =
                                collect_toml_string_array(&lines, &mut idx, v_raw, "risk_tags")?;
                        }
                        "min_quorum" => {
                            let val_str = parse_toml_string_val(v_raw)?;
                            let q = val_str.parse::<usize>().map_err(|_| {
                                format!("invalid `min_quorum` at line {line_no}: `{val_str}`")
                            })?;
                            if q == 0 {
                                return Err(format!(
                                    "`min_quorum = 0` is not permitted in [[approval_policies]] at line {line_no}"
                                ));
                            }
                            draft.min_quorum = Some(q);
                        }
                        "required_roles" => {
                            draft.required_roles = collect_toml_string_array(
                                &lines,
                                &mut idx,
                                v_raw,
                                "required_roles",
                            )?;
                        }
                        "veto_roles" => {
                            draft.veto_roles = collect_toml_string_array(
                                &lines,
                                &mut idx,
                                v_raw,
                                "veto_roles",
                            )?;
                        }
                        other => {
                            return Err(format!(
                                "unknown key `{other}` in [[approval_policies]] at line {line_no}"
                            ));
                        }
                    }
                }
            }
            idx += 1;
        }

        flush_section(
            &mut section,
            &mut maintainers,
            &mut seen_ids,
            &mut approval_policies,
            &mut seen_policy_names,
        )?;
        Ok(Self {
            maintainers,
            quorum_two_way_door,
            quorum_one_way_door,
            approval_policies,
        })
    }

}
