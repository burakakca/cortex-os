//! Comment-preserving `scip_sensitivity: shareable` append for operator constitutions, verified
//! with both `yaml_lite` (`Constitution::from_yaml_str`) and `serde_yaml` (used by `cortex upgrade`).

#![forbid(unsafe_code)]

use cortex_core::{Constitution, Sensitivity};

const SCIP_KEY: &str = "scip_sensitivity";
const SCIP_LINE: &str = "scip_sensitivity: shareable";

/// Column of the root mapping: indentation of the first line that is not blank, a comment, or a
/// document marker.
fn root_indent(raw: &str) -> usize {
    raw.lines()
        .map(|line| line.trim_start_matches('\u{feff}').trim_end_matches('\r'))
        .find(|l| {
            let t = l.trim_start();
            !t.is_empty() && !t.starts_with('#') && t != "---" && t != "..."
        })
        .map_or(0, |l| l.len() - l.trim_start().len())
}

/// Top-level YAML keys (column 0, plain or quoted) in `raw`.
fn top_level_keys(raw: &str) -> impl Iterator<Item = String> + '_ {
    raw.lines().filter_map(|line| {
        let l = line.trim_start_matches('\u{feff}');
        if l.starts_with([' ', '\t', '#', '-']) {
            return None;
        }
        let (key, _) = l.split_once(':')?;
        Some(key.trim().trim_matches(['"', '\'']).to_string())
    })
}

/// Textual problems that make an append unsafe even though the parsed field is unset: a root
/// mapping that does not start at column 0 (its keys could not be checked), an empty or `null`
/// key (duplicate after append), or a near-miss spelling an operator meant to set.
pub(crate) fn scip_key_problem(raw: &str) -> Option<&'static str> {
    if root_indent(raw) != 0 {
        return Some("root mapping is indented; add `scip_sensitivity: shareable` manually");
    }
    for key in top_level_keys(raw) {
        if key == SCIP_KEY {
            return Some("`scip_sensitivity` key is present but empty or null; set it manually");
        }
        let folded: String = key.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        if folded.eq_ignore_ascii_case("scipsensitivity") {
            return Some("found a misspelled `scip_sensitivity` key; fix it manually");
        }
    }
    None
}

/// Line ending to append with: the file's final line ending, or CRLF when the file has no final
/// newline but uses CRLF elsewhere.
fn line_ending(raw: &str) -> &'static str {
    if raw.ends_with("\r\n") || (!raw.ends_with('\n') && raw.contains("\r\n")) {
        "\r\n"
    } else {
        "\n"
    }
}

/// Append `scip_sensitivity: shareable` to operator YAML, keeping comments, order, and line
/// endings, and verify that only that field changed.
pub(crate) fn append_scip_shareable(raw: &str) -> Result<String, String> {
    let original = Constitution::from_yaml_str(raw)?;
    if original.scip_sensitivity.is_some() {
        return Err("`scip_sensitivity` is already set".into());
    }
    if let Some(problem) = scip_key_problem(raw) {
        return Err(problem.into());
    }
    let newline = line_ending(raw);
    let mut out = String::with_capacity(raw.len() + SCIP_LINE.len() + 2);
    out.push_str(raw);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push_str(newline);
    }
    out.push_str(SCIP_LINE);
    out.push_str(newline);
    if out.len() > cortex_core::MAX_CONSTITUTION_BYTES {
        return Err(format!(
            "appending `scip_sensitivity: shareable` exceeds the {} KiB constitution size limit; edit it manually",
            cortex_core::MAX_CONSTITUTION_BYTES / 1024
        ));
    }
    let parsed = Constitution::from_yaml_str(&out)
        .map_err(|e| format!("appended constitution does not parse ({e}); edit it manually"))?;
    let mut expected = original;
    expected.scip_sensitivity = Some(Sensitivity::Shareable);
    let serde_ok = serde_yaml::from_str::<serde_yaml::Value>(&out)
        .ok()
        .and_then(|v| v.get(SCIP_KEY).and_then(|s| s.as_str().map(str::to_owned)))
        .is_some_and(|s| s == "shareable");
    if parsed != expected || !serde_ok {
        return Err("appending `scip_sensitivity` changed other fields (multi-document or unusual YAML); edit it manually".into());
    }
    Ok(out)
}
