//! Symlink-, EUID-, and size-bounded `docs/adr/` and `_cortex/decisions/` Markdown scanner.

#![forbid(unsafe_code)]

use super::AdrHealthError;
use super::workspace_files::is_os_sandbox_eperm_io;
use crate::adr_id::{
    MAX_ADR_SCAN_DEPTH, MAX_ADR_SCAN_ENTRIES, extract_leading_dated_adr_uid_from_stem,
};
use crate::adr_registry::MAX_ADR_FILE_BYTES;
use crate::fs_safe::open_read_nofollow;
use crate::md_sync::parse_markdown_adr;
use crate::schema::Sensitivity;
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(crate) enum AdrReadFailure {
    SizeLimitExceeded(usize),
    InvalidUtf8OrNul(String),
}

#[derive(Debug, Clone)]
pub(crate) struct RawAdrFile {
    pub(crate) rel_path: String,
    pub(crate) content: Result<String, AdrReadFailure>,
}

fn is_markdown_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
}

fn is_index_or_readme_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("readme.md") || n.eq_ignore_ascii_case("index.md"))
}

fn is_plain_index_or_readme(path: &Path, raw: &str) -> bool {
    is_index_or_readme_name(path) && !raw.trim_start_matches('\u{feff}').starts_with("---")
}

fn verify_subdir_chain_nofollow(
    canon_ws_root: &Path,
    segments: &[&str],
    expected_euid: u32,
) -> Result<Option<PathBuf>, AdrHealthError> {
    let mut cur = canon_ws_root.to_path_buf();
    for seg in segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if is_os_sandbox_eperm_io(&e) => {
                return Err(AdrHealthError::UsageOrLimit(format!(
                    "sandbox EPERM inspecting `{}`: {e}",
                    cur.display()
                )));
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(AdrHealthError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                    cur.display()
                )));
            }
            Err(e) => {
                return Err(AdrHealthError::UsageOrLimit(format!(
                    "failed inspecting `{}`: {e}",
                    cur.display()
                )));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(AdrHealthError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlink or non-directory `{}`",
                        cur.display()
                    )));
                }
                if meta.uid() != expected_euid {
                    return Err(AdrHealthError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: EUID mismatch on directory `{}` (expected {expected_euid}, got {})",
                        cur.display(),
                        meta.uid()
                    )));
                }
            }
        }
    }
    Ok(Some(cur))
}

fn read_local_adr_file_nofollow(
    path: &Path,
    expected_euid: u32,
) -> Result<Result<String, AdrReadFailure>, AdrHealthError> {
    let mut file = open_read_nofollow(path).map_err(|e| {
        if is_os_sandbox_eperm_io(&e) {
            AdrHealthError::UsageOrLimit(format!("sandbox EPERM opening `{}`: {e}", path.display()))
        } else if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
            || e.kind() == io::ErrorKind::InvalidData
        {
            AdrHealthError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular ADR `{}`: {e}",
                path.display()
            ))
        } else {
            AdrHealthError::UsageOrLimit(format!("failed opening `{}`: {e}", path.display()))
        }
    })?;
    let meta = file.metadata().map_err(|e| {
        AdrHealthError::UsageOrLimit(format!("fstat `{}` failed: {e}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(AdrHealthError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: non-regular entry `{}`",
            path.display()
        )));
    }
    if meta.uid() != expected_euid {
        return Err(AdrHealthError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
            path.display(),
            meta.uid()
        )));
    }
    if meta.len() > MAX_ADR_FILE_BYTES as u64 {
        // Plain index/README docs without YAML frontmatter are skipped even if > 64 KiB.
        if is_index_or_readme_name(path) {
            let mut prefix = [0u8; 8];
            let n = file.read(&mut prefix).unwrap_or(0);
            if let Ok(head) = std::str::from_utf8(&prefix[..n])
                && !head.trim_start_matches('\u{feff}').starts_with("---")
            {
                return Ok(Ok(String::new()));
            }
        }
        return Ok(Err(AdrReadFailure::SizeLimitExceeded(meta.len() as usize)));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).saturating_add(1));
    (&mut file)
        .take((MAX_ADR_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| {
            AdrHealthError::UsageOrLimit(format!("failed reading `{}`: {e}", path.display()))
        })?;
    if buf.len() > MAX_ADR_FILE_BYTES {
        return Ok(Err(AdrReadFailure::SizeLimitExceeded(buf.len())));
    }
    if buf.contains(&0) {
        return Ok(Err(AdrReadFailure::InvalidUtf8OrNul(
            "ADR file contains disallowed NUL byte".to_string(),
        )));
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(Ok(s)),
        Err(e) => Ok(Err(AdrReadFailure::InvalidUtf8OrNul(format!(
            "ADR file is not valid UTF-8: {e}"
        )))),
    }
}

pub(crate) fn scan_docs_adr_files_nofollow(
    canon_ws_root: &Path,
    expected_euid: u32,
) -> Result<(bool, Vec<RawAdrFile>), AdrHealthError> {
    let Some(docs_adr) =
        verify_subdir_chain_nofollow(canon_ws_root, &["docs", "adr"], expected_euid)?
    else {
        return Ok((false, Vec::new()));
    };
    let mut files = Vec::new();
    let mut scanned_entries = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(docs_adr, 0)];

    while let Some((dir, depth)) = stack.pop() {
        let rd = fs::read_dir(&dir).map_err(|e| {
            AdrHealthError::UsageOrLimit(format!("failed reading `{}`: {e}", dir.display()))
        })?;
        let mut children = Vec::new();
        for ent_res in rd {
            let ent = ent_res.map_err(|e| {
                AdrHealthError::UsageOrLimit(format!(
                    "failed reading dir entry in `{}`: {e}",
                    dir.display()
                ))
            })?;
            children.push(ent.path());
        }
        children.sort();

        for path in children {
            let meta = fs::symlink_metadata(&path).map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    AdrHealthError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                        path.display()
                    ))
                } else {
                    AdrHealthError::UsageOrLimit(format!("failed lstat `{}`: {e}", path.display()))
                }
            })?;
            if meta.file_type().is_symlink() {
                return Err(AdrHealthError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink `{}` inside `docs/adr`",
                    path.display()
                )));
            }
            if meta.uid() != expected_euid {
                return Err(AdrHealthError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
                    path.display(),
                    meta.uid()
                )));
            }
            if meta.is_dir() {
                if depth >= MAX_ADR_SCAN_DEPTH {
                    return Err(AdrHealthError::UsageOrLimit(format!(
                        "ADR scan depth exceeded limit ({MAX_ADR_SCAN_DEPTH}) at `{}`",
                        path.display()
                    )));
                }
                stack.push((path, depth + 1));
                continue;
            }
            if !meta.file_type().is_file() {
                return Err(AdrHealthError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing non-regular entry `{}` inside `docs/adr`",
                    path.display()
                )));
            }
            scanned_entries += 1;
            if scanned_entries > MAX_ADR_SCAN_ENTRIES {
                return Err(AdrHealthError::UsageOrLimit(format!(
                    "ADR scan entry count exceeded limit ({MAX_ADR_SCAN_ENTRIES})"
                )));
            }
            if !is_markdown_file(&path) {
                continue;
            }
            let rel_path = path
                .strip_prefix(canon_ws_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let content = read_local_adr_file_nofollow(&path, expected_euid)?;
            if let Ok(ref raw) = content
                && is_plain_index_or_readme(&path, raw)
            {
                continue;
            }
            files.push(RawAdrFile { rel_path, content });
        }
    }

    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok((true, files))
}

#[derive(Default)]
pub(crate) struct ExternalDecisionsScan {
    pub(crate) uids: HashSet<String>,
    pub(crate) raw_files: Vec<RawAdrFile>,
    pub(crate) sandbox_restricted: bool,
}

fn record_external_decision_uids(
    path: &Path,
    fm_opt: Option<&crate::md_sync::MarkdownFrontmatter>,
    uids: &mut HashSet<String>,
) {
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        let up = stem.trim().to_ascii_uppercase();
        if !up.is_empty() {
            uids.insert(up);
        }
        if let Some(dated) = extract_leading_dated_adr_uid_from_stem(stem) {
            uids.insert(dated);
        }
    }
    if let Some(fm) = fm_opt
        && let Some(uid) = fm
            .uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        uids.insert(uid.to_ascii_uppercase());
    }
}

pub(crate) fn scan_external_decisions_uids_nofollow(
    canon_ws_root: &Path,
    expected_euid: u32,
    strictly_local: bool,
) -> Result<ExternalDecisionsScan, AdrHealthError> {
    let ext_dir = match verify_subdir_chain_nofollow(
        canon_ws_root,
        &["_cortex", "decisions"],
        expected_euid,
    ) {
        Ok(Some(d)) => d,
        Ok(None) => return Ok(ExternalDecisionsScan::default()),
        Err(AdrHealthError::UsageOrLimit(msg)) if msg.contains("sandbox EPERM") => {
            return Ok(ExternalDecisionsScan {
                sandbox_restricted: true,
                ..Default::default()
            });
        }
        Err(e) => return Err(e),
    };
    let mut uids = HashSet::new();
    let mut raw_files = Vec::new();
    let mut sandbox_restricted = false;
    let mut scanned = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(ext_dir, 0)];
    'outer: while let Some((dir, depth)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if is_os_sandbox_eperm_io(&e) => {
                sandbox_restricted = true;
                continue;
            }
            Err(_) => continue,
        };
        for ent_res in rd {
            let Ok(ent) = ent_res else {
                continue;
            };
            let path = ent.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if is_os_sandbox_eperm_io(&e) => {
                    sandbox_restricted = true;
                    continue;
                }
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(AdrHealthError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                        path.display()
                    )));
                }
                Err(e) => {
                    return Err(AdrHealthError::UsageOrLimit(format!(
                        "failed lstat `{}`: {e}",
                        path.display()
                    )));
                }
            };
            if meta.file_type().is_symlink() {
                return Err(AdrHealthError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink `{}` inside `_cortex/decisions`",
                    path.display()
                )));
            }
            if meta.uid() != expected_euid {
                return Err(AdrHealthError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
                    path.display(),
                    meta.uid()
                )));
            }
            if meta.is_dir() {
                if depth < MAX_ADR_SCAN_DEPTH {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !meta.file_type().is_file() {
                return Err(AdrHealthError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing non-regular entry `{}` inside `_cortex/decisions`",
                    path.display()
                )));
            }
            scanned += 1;
            if scanned > MAX_ADR_SCAN_ENTRIES {
                break 'outer;
            }
            if !is_markdown_file(&path) {
                continue;
            }
            let raw = match read_local_adr_file_nofollow(&path, expected_euid) {
                Ok(Ok(s)) => s,
                Ok(Err(_)) => continue,
                Err(AdrHealthError::UsageOrLimit(msg)) if msg.contains("sandbox EPERM") => {
                    sandbox_restricted = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let rel_path = path
                .strip_prefix(canon_ws_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let parsed_opt = parse_markdown_adr(&raw).ok();
            raw_files.push(RawAdrFile {
                rel_path,
                content: Ok(raw),
            });
            // Fail closed under `cloud_llm`: only expose external decision UIDs/stems when
            // frontmatter explicitly declares `public` or `shareable` sensitivity (`H12`).
            if !strictly_local {
                let cloud_visible = parsed_opt.as_ref().is_some_and(|p| {
                    matches!(
                        p.frontmatter.sensitivity,
                        Some(Sensitivity::Public | Sensitivity::Shareable)
                    )
                });
                if !cloud_visible {
                    continue;
                }
            }
            record_external_decision_uids(
                &path,
                parsed_opt.as_ref().map(|p| &p.frontmatter),
                &mut uids,
            );
        }
    }
    raw_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(ExternalDecisionsScan {
        uids,
        raw_files,
        sandbox_restricted,
    })
}
