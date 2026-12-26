//! Idempotent frontmatter UID-list updaters (`supersedes:`, `amends:`) shared across
//! `cortex adr supersede` and `cortex adr amend`, enforcing UID grammar, self-link refusal,
//! `amends ∩ supersedes == ∅`, and atomic clearing of stale cryptographic signatures on mutation.

#![forbid(unsafe_code)]

use super::yaml_emit::render_frontmatter_yaml_lite_compatible;
use super::{split_markdown_frontmatter, strip_signature_keys};
use cortex_core::{is_valid_adr_uid, parse_markdown_adr};
use std::io;

fn read_uid_list_from_map(map: &serde_yaml::Mapping, key_name: &str) -> io::Result<Vec<String>> {
    let key = serde_yaml::Value::String(key_name.to_string());
    match map.get(&key) {
        None | Some(serde_yaml::Value::Null) => Ok(Vec::new()),
        Some(serde_yaml::Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![t.to_string()])
            }
        }
        Some(serde_yaml::Value::Sequence(seq)) => {
            let mut out = Vec::with_capacity(seq.len());
            for item in seq {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                    && !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(s))
                {
                    out.push(s.to_string());
                }
            }
            Ok(out)
        }
        Some(other) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid `{key_name}` frontmatter type: {other:?}"),
        )),
    }
}

fn update_adr_uid_list_frontmatter(
    raw: &str,
    target_uid_raw: &str,
    list_key_name: &str,
    conflict_key_name: &str,
    verb_label: &str,
) -> io::Result<(String, bool)> {
    let target_uid = target_uid_raw.trim();
    if target_uid.is_empty()
        || target_uid.bytes().any(|b| b == 0)
        || target_uid.chars().any(char::is_control)
        || !is_valid_adr_uid(target_uid)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "target UID `{target_uid}` for `{list_key_name}` must match ^[A-Z][A-Z0-9_-]{{1,63}}$"
            ),
        ));
    }

    let (fm_opt, body) = split_markdown_frontmatter(raw);
    let canonical_body = body.trim();
    let mut map: serde_yaml::Mapping = match fm_opt {
        Some(fm_str) if !fm_str.trim().is_empty() => serde_yaml::from_str(fm_str).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid YAML frontmatter: {e}"),
            )
        })?,
        _ => serde_yaml::Mapping::new(),
    };

    if let Some(self_uid) = map
        .get(serde_yaml::Value::String("uid".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim)
        && !self_uid.is_empty()
        && self_uid.eq_ignore_ascii_case(target_uid)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ADR `{self_uid}` cannot {verb_label} itself"),
        ));
    }

    let conflict_list = read_uid_list_from_map(&map, conflict_key_name)?;
    if conflict_list
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(target_uid))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "AMENDS_SUPERSEDES_CONFLICT: UID `{target_uid}` already appears in `{conflict_key_name}:`; an ADR cannot simultaneously amend and supersede the same target"
            ),
        ));
    }
    if list_key_name == "supersedes" {
        let depends_list = read_uid_list_from_map(&map, "depends_on")?;
        if depends_list
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(target_uid))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "DEPENDS_ON_SUPERSEDES_CONFLICT: UID `{target_uid}` already appears in `depends_on:`; an ADR cannot simultaneously depend on and supersede the same target"
                ),
            ));
        }
    }

    let mut list = read_uid_list_from_map(&map, list_key_name)?;
    if list.iter().any(|u| u.eq_ignore_ascii_case(target_uid)) {
        return Ok((raw.to_string(), false));
    }
    list.push(target_uid.to_string());

    let seq_vals = list
        .into_iter()
        .map(serde_yaml::Value::String)
        .collect::<Vec<_>>();
    map.insert(
        serde_yaml::Value::String(list_key_name.to_string()),
        serde_yaml::Value::Sequence(seq_vals),
    );

    // Both `supersedes` and `amends` are cryptographically bound into
    // `adr_frontmatter_bound_digest`; clear any stale signature fields and
    // `cortex_bound_blake3` atomically whenever a new entry is added so callers must re-sign.
    strip_signature_keys(&mut map);
    map.remove(serde_yaml::Value::String("cortex_bound_blake3".to_string()));

    let clean_yaml = render_frontmatter_yaml_lite_compatible(&map)?;
    let rendered = format!("---\n{clean_yaml}\n---\n\n{canonical_body}\n");
    parse_markdown_adr(&rendered).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((rendered, true))
}

/// Idempotently add `superseded_uid` to an ADR document's YAML `supersedes:` list.
///
/// Preserves the Markdown body and existing `supersedes` entries. Rejects self-supersession
/// (case-insensitively) and conflicts with `amends:`. Because `supersedes` is cryptographically
/// bound into `adr_frontmatter_bound_digest`, adding a new entry atomically clears stale
/// signatures and `cortex_bound_blake3`; an idempotent no-op leaves valid signatures untouched.
pub fn update_adr_supersedes_frontmatter(
    raw: &str,
    superseded_uid: &str,
) -> io::Result<(String, bool)> {
    update_adr_uid_list_frontmatter(raw, superseded_uid, "supersedes", "amends", "supersede")
}

/// Idempotently add `amended_uid` to an ADR document's YAML `amends:` list.
///
/// Preserves the Markdown body and existing `amends` entries. Rejects self-amendment
/// (case-insensitively) and conflicts with `supersedes:`. Because `amends` is cryptographically
/// bound into `adr_frontmatter_bound_digest`, adding a new entry atomically clears stale
/// signatures and `cortex_bound_blake3`; an idempotent no-op leaves valid signatures untouched.
pub fn update_adr_amends_frontmatter(
    raw: &str,
    amended_uid: &str,
) -> io::Result<(String, bool)> {
    update_adr_uid_list_frontmatter(raw, amended_uid, "amends", "supersedes", "amend")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_DOC: &str = "\
---
uid: ADR-0400
title: Narrow Clarification
epistemic_status: HUMAN_VERIFIED
stamped_blake3: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
cortex_bound_blake3: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
cortex_signer: alice
cortex_sig: fake-sig
---

Clarify clause 2 without revoking the base ADR.
";

    #[test]
    fn amends_and_supersedes_enforce_disjointness_self_rejection_and_sig_clearing() {
        let (amended, changed) =
            update_adr_amends_frontmatter(SAMPLE_DOC, "ADR-0100").expect("add amends");
        assert!(changed);
        assert!(!amended.contains("cortex_sig:"));
        assert!(!amended.contains("cortex_bound_blake3:"));
        let parsed = parse_markdown_adr(&amended).expect("roundtrip parse");
        assert_eq!(parsed.frontmatter.amends, vec!["ADR-0100".to_string()]);

        // Idempotent no-op preserves document verbatim.
        let (again, changed_again) =
            update_adr_amends_frontmatter(&amended, "ADR-0100").expect("idempotent");
        assert!(!changed_again);
        assert_eq!(again, amended);

        // Case-insensitive self-amendment rejected.
        assert!(update_adr_amends_frontmatter(SAMPLE_DOC, "ADR-0400").is_err());

        // Invalid UID rejected.
        assert!(update_adr_amends_frontmatter(SAMPLE_DOC, "bad uid").is_err());

        // `amends ∩ supersedes != ∅` rejected in BOTH directions.
        let err = update_adr_supersedes_frontmatter(&amended, "ADR-0100")
            .expect_err("cannot supersede already-amended target");
        assert!(err.to_string().contains("AMENDS_SUPERSEDES_CONFLICT"));

        let (sup, _) =
            update_adr_supersedes_frontmatter(SAMPLE_DOC, "ADR-0200").expect("add supersedes");
        let err2 = update_adr_amends_frontmatter(&sup, "ADR-0200")
            .expect_err("cannot amend already-superseded target");
        assert!(err2.to_string().contains("AMENDS_SUPERSEDES_CONFLICT"));
    }
}
