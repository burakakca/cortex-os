//! Collision-safe ADR identifier generation (`ADR-YYYYMMDD-<6HEX>`), bounded `O_NOFOLLOW`
//! workspace ADR UID scanning, canonical stored-body formatting, and unified fallback UID
//! derivation (`ADR-20261215-2C9408`).

#![forbid(unsafe_code)]

use crate::adr_registry::is_valid_adr_uid;
use crate::fs_safe::verify_no_symlink_chain_full;
use crate::ipc_auth::{current_euid, fill_os_csprng_bytes};
use crate::md_sync::{extract_risk_tags_from_node_body, parse_markdown_adr};
use crate::path_globs::extract_path_globs_from_text;
use crate::util::format_utc_iso8601_from_unix_secs;
use crate::yaml_lite::format_canonical_inline_yaml_list_header;
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_ADR_UID_GENERATION_ATTEMPTS: usize = 8;
pub const MAX_ADR_SCAN_DEPTH: usize = 4;
pub const MAX_ADR_SCAN_ENTRIES: usize = 512;
pub const MAX_ADR_HEADER_SCAN_BYTES: usize = 64 * 1024;

/// Structured error returned by [`scan_workspace_adr_uids_nofollow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdrScanError {
    /// Symlink, non-regular entry, or EUID ownership violation (must fail closed with `EXIT 78`).
    Tamper(String),
    /// Depth cap, entry cap, or non-tamper I/O error (maps to `CLI_USAGE_ERROR` `EXIT 64`).
    LimitOrIo(String),
}

impl std::fmt::Display for AdrScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tamper(msg) | Self::LimitOrIo(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for AdrScanError {}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Strictly validate an 8-digit UTC calendar date (`YYYYMMDD`) and return `(raw, "YYYY-MM-DD")`.
pub fn validate_utc_yyyymmdd(raw: &str) -> Result<(&str, String), String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 8 || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid UTC date `{raw}`: expected strictly 8 ASCII digits (`YYYYMMDD`)"
        ));
    }
    let year: u32 = trimmed[0..4]
        .parse()
        .map_err(|_| format!("invalid UTC year in `{raw}`"))?;
    let month: u32 = trimmed[4..6]
        .parse()
        .map_err(|_| format!("invalid UTC month in `{raw}`"))?;
    let day: u32 = trimmed[6..8]
        .parse()
        .map_err(|_| format!("invalid UTC day in `{raw}`"))?;
    if !(1..=12).contains(&month) {
        return Err(format!("invalid UTC month `{month:02}` in `{raw}`"));
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(format!(
            "invalid UTC day `{day:02}` for `{year:04}-{month:02}` in `{raw}`"
        ));
    }
    Ok((
        trimmed,
        format!("{}-{}-{}", &trimmed[0..4], &trimmed[4..6], &trimmed[6..8]),
    ))
}

/// Format current UTC wall-clock date as `("YYYYMMDD", "YYYY-MM-DD")`.
pub fn current_utc_yyyymmdd_and_iso_date() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let iso = format_utc_iso8601_from_unix_secs(secs);
    let iso_date = iso.get(0..10).unwrap_or("1970-01-01").to_string();
    let yyyymmdd = format!(
        "{}{}{}",
        &iso_date[0..4],
        &iso_date[5..7],
        &iso_date[8..10]
    );
    (yyyymmdd, iso_date)
}

fn encode_hex_upper_3(bytes: [u8; 3]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(6);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Generate a collision-safe `ADR-YYYYMMDD-<6HEX>` identifier using an injected 3-byte RNG
/// source and uniqueness predicate, retrying up to [`MAX_ADR_UID_GENERATION_ATTEMPTS`] (`8`).
pub fn generate_collision_safe_adr_uid_with_rng<R, F>(
    yyyymmdd: &str,
    mut fill_3_bytes: R,
    mut is_taken: F,
) -> Result<String, String>
where
    R: FnMut(&mut [u8; 3]) -> io::Result<()>,
    F: FnMut(&str) -> Result<bool, String>,
{
    let (clean_date, _) = validate_utc_yyyymmdd(yyyymmdd)?;
    for _ in 0..MAX_ADR_UID_GENERATION_ATTEMPTS {
        let mut rnd = [0u8; 3];
        fill_3_bytes(&mut rnd)
            .map_err(|e| format!("OS CSPRNG failed generating ADR UID suffix: {e}"))?;
        let candidate = format!("ADR-{clean_date}-{}", encode_hex_upper_3(rnd));
        if !is_valid_adr_uid(&candidate) {
            return Err(format!("generated invalid ADR UID `{candidate}`"));
        }
        if !is_taken(&candidate)? {
            return Ok(candidate);
        }
    }
    Err(format!(
        "ADR_UID_GENERATION_EXHAUSTED: failed generating unused ADR UID after {MAX_ADR_UID_GENERATION_ATTEMPTS} attempts for {clean_date}"
    ))
}

/// Generate a collision-safe `ADR-YYYYMMDD-<6HEX>` identifier via OS CSPRNG (`/dev/urandom`).
pub fn generate_collision_safe_adr_uid_with<F>(
    yyyymmdd: &str,
    is_taken: F,
) -> Result<String, String>
where
    F: FnMut(&str) -> Result<bool, String>,
{
    generate_collision_safe_adr_uid_with_rng(
        yyyymmdd,
        |buf| fill_os_csprng_bytes(buf),
        is_taken,
    )
}

/// Extract a leading `ADR-YYYYMMDD-<6HEX>` token (uppercased) from a filename stem when bounded
/// by end-of-stem, `-`, or `_`.
pub fn extract_leading_dated_adr_uid_from_stem(stem: &str) -> Option<String> {
    let b = stem.as_bytes();
    // "ADR-" (4) + YYYYMMDD (8) + "-" (1) + 6HEX (6) = 19 bytes.
    if b.len() < 19 {
        return None;
    }
    if !b[0..4].eq_ignore_ascii_case(b"ADR-")
        || !b[4..12].iter().all(|c| c.is_ascii_digit())
        || b[12] != b'-'
        || !b[13..19].iter().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    if b.len() > 19 && b[19] != b'-' && b[19] != b'_' {
        return None;
    }
    Some(stem[..19].to_ascii_uppercase())
}

fn is_markdown_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
}

fn read_yaml_frontmatter_header_nofollow(
    path: &Path,
    expected_euid: u32,
) -> Result<Option<String>, AdrScanError> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) || e.kind() == io::ErrorKind::PermissionDenied {
            AdrScanError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or unreadable ADR `{}`: {e}",
                path.display()
            ))
        } else {
            AdrScanError::LimitOrIo(format!("failed opening `{}`: {e}", path.display()))
        }
    })?;
    let meta = file.metadata().map_err(|e| {
        AdrScanError::LimitOrIo(format!("failed fstat on `{}`: {e}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(AdrScanError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: non-regular entry `{}`",
            path.display()
        )));
    }
    if meta.uid() != expected_euid {
        return Err(AdrScanError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
            path.display(),
            meta.uid()
        )));
    }

    let limited = file.take(MAX_ADR_HEADER_SCAN_BYTES as u64);
    let mut reader = BufReader::new(limited);
    let mut first_line = String::new();
    match reader.read_line(&mut first_line) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(_) => return Ok(None),
    }
    let first_clean = first_line.strip_prefix('\u{feff}').unwrap_or(&first_line);
    if first_clean.trim() != "---" {
        return Ok(None);
    }

    let mut header = String::from("---\n");
    let mut found_closing = false;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                if line.contains('\0') {
                    return Ok(None);
                }
                let trimmed = line.trim();
                if trimmed == "---" || trimmed == "..." {
                    header.push_str("---\n");
                    found_closing = true;
                    break;
                }
                header.push_str(&line);
            }
            Err(_) => return Ok(None),
        }
    }
    Ok(found_closing.then_some(header))
}

fn verify_scan_dir_chain_nofollow(
    workspace_root: &Path,
    segments: &[&str],
    expected_euid: u32,
) -> Result<Option<PathBuf>, AdrScanError> {
    let mut cur = workspace_root.to_path_buf();
    for seg in segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(AdrScanError::Tamper(format!("POLICY_TAMPER_DETECTED: symlink loop at `{}`", cur.display())));
            }
            Err(e) => return Err(AdrScanError::LimitOrIo(format!("failed inspecting `{}`: {e}", cur.display()))),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(AdrScanError::Tamper(format!("POLICY_TAMPER_DETECTED: refusing symlink or non-directory `{}`", cur.display())));
                }
                if meta.uid() != expected_euid {
                    return Err(AdrScanError::Tamper(format!("POLICY_TAMPER_DETECTED: EUID mismatch on directory `{}` (expected {expected_euid}, got {})", cur.display(), meta.uid())));
                }
            }
        }
    }
    Ok(Some(cur))
}

/// Scan `docs/adr` and `_cortex/decisions` beneath `workspace_root` using strict `O_NOFOLLOW` +
/// `fstat`/EUID verification and bounded depth (`4`), entry count (`512`), and header reads
/// (`<= 64 KiB`), returning all occupied uppercase ADR UIDs and filename stem prefixes.
pub fn scan_workspace_adr_uids_nofollow(
    workspace_root: &Path,
) -> Result<HashSet<String>, AdrScanError> {
    scan_workspace_adr_uids_nofollow_with_euid(workspace_root, current_euid())
}

pub fn scan_workspace_adr_uids_nofollow_with_euid(
    workspace_root: &Path,
    expected_euid: u32,
) -> Result<HashSet<String>, AdrScanError> {
    verify_no_symlink_chain_full(workspace_root).map_err(AdrScanError::Tamper)?;
    let ws_meta = fs::symlink_metadata(workspace_root)
        .map_err(|e| AdrScanError::LimitOrIo(format!("failed inspecting workspace root `{}`: {e}", workspace_root.display())))?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return Err(AdrScanError::Tamper(format!("POLICY_TAMPER_DETECTED: workspace root `{}` must be a real directory", workspace_root.display())));
    }

    let mut occupied: HashSet<String> = HashSet::new();
    let mut scanned_files: usize = 0;

    for rel_chain in [&["docs", "adr"][..], &["_cortex", "decisions"][..]] {
        let Some(root_dir) = verify_scan_dir_chain_nofollow(workspace_root, rel_chain, expected_euid)? else {
            continue;
        };
        let mut stack: Vec<(PathBuf, usize)> = vec![(root_dir, 0)];
        while let Some((dir, depth)) = stack.pop() {
            let rd = fs::read_dir(&dir)
                .map_err(|e| AdrScanError::LimitOrIo(format!("failed reading directory `{}`: {e}", dir.display())))?;
            for ent_res in rd {
                let ent = ent_res
                    .map_err(|e| AdrScanError::LimitOrIo(format!("failed reading entry in `{}`: {e}", dir.display())))?;
                let path = ent.path();
                let meta = fs::symlink_metadata(&path).map_err(|e| {
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        AdrScanError::Tamper(format!("POLICY_TAMPER_DETECTED: symlink loop at `{}`", path.display()))
                    } else {
                        AdrScanError::LimitOrIo(format!("failed lstat on `{}`: {e}", path.display()))
                    }
                })?;
                if meta.file_type().is_symlink() {
                    return Err(AdrScanError::Tamper(format!("POLICY_TAMPER_DETECTED: refusing symlink `{}` inside ADR directory", path.display())));
                }
                if meta.uid() != expected_euid {
                    return Err(AdrScanError::Tamper(format!("POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})", path.display(), meta.uid())));
                }
                if meta.is_dir() {
                    if depth >= MAX_ADR_SCAN_DEPTH {
                        return Err(AdrScanError::LimitOrIo(format!("ADR scan depth exceeded limit ({MAX_ADR_SCAN_DEPTH}) at `{}`", path.display())));
                    }
                    stack.push((path, depth + 1));
                    continue;
                }
                if !meta.file_type().is_file() {
                    return Err(AdrScanError::Tamper(format!("POLICY_TAMPER_DETECTED: refusing non-regular entry `{}` inside ADR directory", path.display())));
                }
                scanned_files += 1;
                if scanned_files > MAX_ADR_SCAN_ENTRIES {
                    return Err(AdrScanError::LimitOrIo(format!("ADR scan entry count exceeded limit ({MAX_ADR_SCAN_ENTRIES})")));
                }
                if !is_markdown_extension(&path) {
                    continue;
                }
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let upper_stem = stem.trim().to_ascii_uppercase();
                    if !upper_stem.is_empty() {
                        occupied.insert(upper_stem);
                    }
                    if let Some(dated_uid) = extract_leading_dated_adr_uid_from_stem(stem) {
                        occupied.insert(dated_uid);
                    }
                }
                if let Some(header_md) = read_yaml_frontmatter_header_nofollow(&path, expected_euid)?
                    && let Ok(parsed) = parse_markdown_adr(&header_md)
                    && let Some(uid) = parsed
                        .frontmatter
                        .uid
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    occupied.insert(uid.to_ascii_uppercase());
                }
            }
        }
    }

    Ok(occupied)
}

fn blake3_upper_hex_8(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let digest = blake3::hash(bytes);
    let mut out = String::with_capacity(8);
    for &b in &digest.as_bytes()[..4] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Derive a canonical uppercase fallback ADR UID from a Markdown file path, deduplicating
/// existing `ADR-` / `DEC-` / `AX-` prefixes and bounding stems exceeding 64 characters to
/// `<= 55` ASCII chars + `'-'` + 8-hex uppercase `BLAKE3(stem)` (`is_valid_adr_uid`).
pub fn derive_canonical_adr_fallback_uid(md_path: &Path) -> String {
    let stem = md_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("adr");
    let cleaned: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        return if stem.trim().is_empty() {
            "ADR-UNNAMED".to_string()
        } else {
            format!("ADR-{}", blake3_upper_hex_8(stem.as_bytes()))
        };
    }
    let candidate = if trimmed.starts_with("ADR-")
        || trimmed.starts_with("DEC-")
        || trimmed.starts_with("AX-")
    {
        trimmed.to_string()
    } else {
        format!("ADR-{trimmed}")
    };
    if candidate.len() <= 64 {
        return candidate;
    }
    let hash8 = blake3_upper_hex_8(stem.as_bytes());
    let prefix = candidate[..55].trim_end_matches('-');
    let safe_prefix = if prefix.is_empty() { "ADR" } else { prefix };
    format!("{safe_prefix}-{hash8}")
}

/// Build the canonical SQLite `nodes.body` representation for a Markdown ADR, appending
/// normalized `path_globs:` and `risk_tags:` trailers at the end when not already embedded.
pub fn build_canonical_adr_stored_body(
    raw_body: &str,
    path_globs: &[String],
    risk_tags: &[String],
) -> String {
    let mut trailers: Vec<String> = Vec::new();
    if !path_globs.is_empty()
        && extract_path_globs_from_text(raw_body).is_empty()
        && let Some(header) =
            format_canonical_inline_yaml_list_header("path_globs", path_globs, false)
    {
        trailers.push(header);
    }
    if !risk_tags.is_empty()
        && extract_risk_tags_from_node_body(raw_body).is_empty()
        && let Some(header) = format_canonical_inline_yaml_list_header("risk_tags", risk_tags, true)
    {
        trailers.push(header);
    }
    if trailers.is_empty() {
        raw_body.to_string()
    } else {
        format!("{}\n\n{}", raw_body.trim_end(), trailers.join("\n"))
    }
}

fn strip_leading_adr_metadata_headers(body: &str) -> (bool, &str) {
    let mut rest = body;
    let mut stripped_any = false;
    loop {
        let trimmed_line = rest.lines().next().map(str::trim).unwrap_or("");
        if trimmed_line.starts_with("path_globs:") || trimmed_line.starts_with("risk_tags:") {
            stripped_any = true;
            if let Some(nl) = rest.find('\n') {
                rest = &rest[nl + 1..];
            } else {
                rest = "";
                break;
            }
        } else {
            break;
        }
    }
    if stripped_any {
        rest = rest.trim_start_matches(['\r', '\n']);
    }
    (stripped_any, rest)
}

fn normalized_glob_set(text: &str) -> BTreeSet<String> {
    extract_path_globs_from_text(text)
        .into_iter()
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty())
        .collect()
}

fn normalized_risk_tag_set(text: &str) -> BTreeSet<String> {
    extract_risk_tags_from_node_body(text)
        .into_iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Compare an existing SQLite `nodes.body` against a parsed ADR's canonical stored body,
/// honoring both trailing `path_globs:`/`risk_tags:` trailers and legacy leading header lines.
pub fn adr_stored_body_matches_canonical(
    existing_body: &str,
    parsed_body: &str,
    path_globs: &[String],
    risk_tags: &[String],
) -> bool {
    let canonical = build_canonical_adr_stored_body(parsed_body, path_globs, risk_tags);
    if existing_body == canonical {
        return true;
    }
    let (had_leading, existing_prose) = strip_leading_adr_metadata_headers(existing_body);
    if !had_leading {
        return false;
    }
    if existing_prose.trim() != parsed_body.trim() {
        return false;
    }
    normalized_glob_set(existing_body) == normalized_glob_set(&canonical)
        && normalized_risk_tag_set(existing_body) == normalized_risk_tag_set(&canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn fresh_tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cx-adr-id-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir tmp");
        dir
    }

    #[test]
    fn validates_strict_yyyymmdd_and_rejects_hyphenated_or_invalid_dates() {
        let (d, iso) = validate_utc_yyyymmdd("20261215").expect("valid date");
        assert_eq!(d, "20261215");
        assert_eq!(iso, "2026-12-15");
        assert!(validate_utc_yyyymmdd("20240229").is_ok());
        assert!(validate_utc_yyyymmdd("20250229").is_err());
        assert!(validate_utc_yyyymmdd("2026-12-15").is_err());
        assert!(validate_utc_yyyymmdd("20261301").is_err());
        assert!(validate_utc_yyyymmdd("20261200").is_err());
    }

    #[test]
    fn generator_skips_taken_uids_and_fails_closed_after_eight_retries() {
        let mut seq = [[0xAA, 0xBB, 0xCC], [0x01, 0x23, 0x45]].into_iter();
        let uid = generate_collision_safe_adr_uid_with_rng(
            "20261215",
            |out| {
                *out = seq.next().unwrap();
                Ok(())
            },
            |cand| Ok(cand == "ADR-20261215-AABBCC"),
        )
        .expect("second attempt succeeds");
        assert_eq!(uid, "ADR-20261215-012345");
        assert!(is_valid_adr_uid(&uid));

        let err = generate_collision_safe_adr_uid_with_rng(
            "20261215",
            |out| {
                *out = [0xDE, 0xAD, 0xBE];
                Ok(())
            },
            |_| Ok(true),
        )
        .expect_err("must exhaust after 8 retries");
        assert!(err.contains("ADR_UID_GENERATION_EXHAUSTED"), "{err}");
    }

    #[test]
    fn stem_prefix_extraction_and_canonical_fallback_uid() {
        assert_eq!(
            extract_leading_dated_adr_uid_from_stem("ADR-20261215-2c9408-my-feature").as_deref(),
            Some("ADR-20261215-2C9408")
        );
        assert_eq!(
            extract_leading_dated_adr_uid_from_stem("adr-20261215-2c9408").as_deref(),
            Some("ADR-20261215-2C9408")
        );
        assert!(extract_leading_dated_adr_uid_from_stem("ADR-20261215-2C9408EXTRA").is_none());
        assert_eq!(
            derive_canonical_adr_fallback_uid(Path::new("docs/adr/001-sqlite-wal.md")),
            "ADR-001-SQLITE-WAL"
        );
        assert_eq!(
            derive_canonical_adr_fallback_uid(Path::new("docs/adr/ADR-20261215-2C9408.md")),
            "ADR-20261215-2C9408"
        );
        // Stems producing > 64 chars are deterministically bounded with 8-hex BLAKE3 suffix.
        let long_a = Path::new(
            "docs/decisions/0012-use-deterministic-multi-region-event-sourcing-with-compaction-v1.md",
        );
        let long_b = Path::new(
            "docs/decisions/0012-use-deterministic-multi-region-event-sourcing-with-compaction-v2.md",
        );
        let uid_a = derive_canonical_adr_fallback_uid(long_a);
        let uid_b = derive_canonical_adr_fallback_uid(long_b);
        assert!(uid_a.len() <= 64 && is_valid_adr_uid(&uid_a), "{uid_a}");
        assert!(uid_b.len() <= 64 && is_valid_adr_uid(&uid_b), "{uid_b}");
        assert_ne!(uid_a, uid_b, "distinct long stems must not collide");
        let non_ascii = derive_canonical_adr_fallback_uid(Path::new("docs/decisions/日本語.md"));
        assert!(is_valid_adr_uid(&non_ascii), "{non_ascii}");
    }

    #[test]
    fn canonical_body_matcher_supports_trailing_and_legacy_leading_headers() {
        let globs = vec!["crates/ui/**".to_string()];
        let tags = vec!["security".to_string()];
        let canonical = build_canonical_adr_stored_body("Render banner.", &globs, &tags);
        assert!(canonical.ends_with("risk_tags: [\"security\"]"));
        assert!(adr_stored_body_matches_canonical(
            &canonical,
            "Render banner.",
            &globs,
            &tags
        ));
        let legacy = "path_globs: [\"crates/ui/**\"]\nRender banner.";
        assert!(adr_stored_body_matches_canonical(
            legacy,
            "Render banner.",
            &globs,
            &[]
        ));
        assert!(!adr_stored_body_matches_canonical(
            legacy,
            "Different banner.",
            &globs,
            &[]
        ));
        assert!(!adr_stored_body_matches_canonical(
            legacy,
            "Render banner.",
            &["crates/other/**".to_string()],
            &[]
        ));
    }

    #[test]
    fn scanner_handles_stems_frontmatter_malformed_wip_and_rejects_symlinks() {
        let ws = fresh_tmp("scan");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::write(
            ws.join("docs/adr/ADR-20261215-112233-wip.md"),
            "---\nuid: [\nbroken yaml\n---\nBody\n",
        )
        .unwrap();
        fs::write(
            ws.join("docs/adr/custom-file.MD"),
            "---\nuid: ADR-20261215-AABBCC\ntitle: Test\n---\nBody\n",
        )
        .unwrap();
        fs::write(ws.join("docs/adr/README.txt"), "ignored non-md").unwrap();

        let uids = scan_workspace_adr_uids_nofollow(&ws).expect("clean scan");
        assert!(uids.contains("ADR-20261215-112233"));
        assert!(uids.contains("ADR-20261215-AABBCC"));

        let outside = ws.join("outside.md");
        fs::write(&outside, "---\nuid: ADR-OUT\n---\n").unwrap();
        symlink(&outside, ws.join("docs/adr/link.md")).unwrap();
        let err = scan_workspace_adr_uids_nofollow(&ws).expect_err("symlink must fail closed");
        assert!(matches!(err, AdrScanError::Tamper(_)), "{err:?}");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn scanner_enforces_euid_mismatch_symlinked_ancestors_non_md_symlinks_fifo_and_bounds() {
        let ws = fresh_tmp("hardening");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        // Large > 64 KiB file with valid short YAML header still extracts uid cleanly.
        let mut big_md = String::from("---\nuid: ADR-20261215-F00BA1\n---\n");
        big_md.push_str(&"x".repeat(70 * 1024));
        fs::write(ws.join("docs/adr/large-valid.md"), &big_md).unwrap();
        // Unterminated YAML header > 64 KiB falls back to stem without DoS-blocking.
        let mut huge_yaml = String::from("---\ntitle: ");
        huge_yaml.push_str(&"y".repeat(70 * 1024));
        fs::write(ws.join("docs/adr/ADR-20261215-FACE01-huge-yaml.markdown"), &huge_yaml).unwrap();

        let uids = scan_workspace_adr_uids_nofollow(&ws).expect("bounded header scan succeeds");
        assert!(uids.contains("ADR-20261215-F00BA1"));
        assert!(uids.contains("ADR-20261215-FACE01"));

        // EUID mismatch fails closed with Tamper.
        let wrong_euid = crate::ipc_auth::current_euid().wrapping_add(1);
        let euid_err = scan_workspace_adr_uids_nofollow_with_euid(&ws, wrong_euid)
            .expect_err("EUID mismatch must fail closed");
        assert!(matches!(euid_err, AdrScanError::Tamper(_)), "{euid_err:?}");

        // Symlinked non-Markdown file at depth fails closed with Tamper.
        let target = ws.join("note.txt");
        fs::write(&target, "note").unwrap();
        let sym_non_md = ws.join("docs/adr/link.txt");
        symlink(&target, &sym_non_md).unwrap();
        let sym_err = scan_workspace_adr_uids_nofollow(&ws).expect_err("non-md symlink must fail");
        assert!(matches!(sym_err, AdrScanError::Tamper(_)), "{sym_err:?}");
        let _ = fs::remove_file(&sym_non_md);

        // Non-regular entry (FIFO) fails closed with Tamper.
        let fifo_path = ws.join("docs/adr/pipe.md");
        if std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .is_ok_and(|s| s.success())
        {
            let fifo_err = scan_workspace_adr_uids_nofollow(&ws).expect_err("FIFO must fail");
            assert!(matches!(fifo_err, AdrScanError::Tamper(_)), "{fifo_err:?}");
            let _ = fs::remove_file(&fifo_path);
        }

        // Depth cap (> 4 nested directories) fails closed with LimitOrIo.
        let deep = ws.join("docs/adr/d1/d2/d3/d4/d5");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("deep.md"), "---\nuid: ADR-DEEP\n---\n").unwrap();
        let depth_err = scan_workspace_adr_uids_nofollow(&ws).expect_err("depth > 4 must fail");
        assert!(matches!(depth_err, AdrScanError::LimitOrIo(_)), "{depth_err:?}");
        let _ = fs::remove_dir_all(ws.join("docs/adr/d1"));

        // Symlinked ancestor dir (`_cortex/decisions`) fails closed with Tamper.
        let real_dec = ws.join("real_dec");
        fs::create_dir_all(&real_dec).unwrap();
        fs::create_dir_all(ws.join("_cortex")).unwrap();
        symlink(&real_dec, ws.join("_cortex/decisions")).unwrap();
        let anc_err = scan_workspace_adr_uids_nofollow(&ws).expect_err("symlinked dir must fail");
        assert!(matches!(anc_err, AdrScanError::Tamper(_)), "{anc_err:?}");
        let _ = fs::remove_file(ws.join("_cortex/decisions"));

        // Entry cap (> 512 entries) fails closed with LimitOrIo.
        let cap_ws = fresh_tmp("entry-cap");
        fs::create_dir_all(cap_ws.join("docs/adr")).unwrap();
        for i in 0..513 {
            fs::write(cap_ws.join(format!("docs/adr/f{i:04}.txt")), "x").unwrap();
        }
        let cap_err = scan_workspace_adr_uids_nofollow(&cap_ws).expect_err("entry cap must fail");
        assert!(matches!(cap_err, AdrScanError::LimitOrIo(_)), "{cap_err:?}");

        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&cap_ws);
    }
}
