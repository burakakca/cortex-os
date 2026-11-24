//! `cortex adr stamp --staged`: Partial-staging-protected (`git diff --name-only` vs
//! `git diff --cached --name-only`), `O_NOFOLLOW | O_NONBLOCK` verified ADR frontmatter stamper
//! (`AC-02.3`, Mimari §4.5).

#![forbid(unsafe_code)]

use crate::ipc::current_euid;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path};
use std::process::Command;

const ADR_O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
const ADR_O_NONBLOCK: i32 = libc::O_NONBLOCK;

pub const MAX_ADR_FILE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StampedAdrItem {
    pub relative_path: String,
    pub uid: String,
    pub body_blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdrStampReport {
    pub stamped: Vec<StampedAdrItem>,
}

fn run_git_lines(workspace_root: &Path, args: &[&str]) -> io::Result<Vec<String>> {
    let out = Command::new("git")
        .current_dir(workspace_root)
        .args(args)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::other(format!(
            "git {} failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8(out.stdout).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "git output contained invalid UTF-8",
        )
    })?;
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

fn verify_safe_relative_md_path(rel: &str) -> io::Result<&Path> {
    let p = Path::new(rel);
    if p.is_absolute()
        || p.components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("ADR path contains forbidden traversal component: {rel}"),
        ));
    }
    if !p
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ADR path is not a .md file: {rel}"),
        ));
    }
    Ok(p)
}

fn read_regular_file_nofollow(workspace_root: &Path, rel_path: &Path) -> io::Result<String> {
    let euid = current_euid();
    let ws_meta = fs::symlink_metadata(workspace_root)?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() || ws_meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workspace root failed symlink/ownership check",
        ));
    }

    let comps: Vec<_> = rel_path.components().collect();
    let mut cur = workspace_root.to_path_buf();
    for comp in &comps[..comps.len().saturating_sub(1)] {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("ADR ancestor directory is symlink or foreign UID: {}", cur.display()),
            ));
        }
    }
    let full_path = cur.join(comps[comps.len() - 1]);

    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(ADR_O_NOFOLLOW | ADR_O_NONBLOCK);
    let mut file = opts.open(&full_path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("ADR target is not an owned regular file: {}", full_path.display()),
        ));
    }
    if meta.len() as usize > MAX_ADR_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR file exceeds 512 KiB safety bound",
        ));
    }

    let mut buf = Vec::with_capacity(meta.len() as usize);
    (&mut file)
        .take((MAX_ADR_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_ADR_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR file exceeds 512 KiB safety bound",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR markdown file contains invalid UTF-8",
        )
    })
}

fn write_regular_file_atomic_nofollow(
    workspace_root: &Path,
    rel_path: &Path,
    content: &str,
) -> io::Result<()> {
    let full_path = workspace_root.join(rel_path);
    let parent = full_path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "ADR path missing parent directory")
    })?;
    let stem = full_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("adr.md");
    let tmp_path = parent.join(format!(".{stem}.cortex-stamp.{}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(ADR_O_NOFOLLOW);
    {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &full_path)
}

/// Split optional `--- ... ---` YAML frontmatter from Markdown body.
pub fn split_markdown_frontmatter(raw: &str) -> (Option<&str>, &str) {
    let normalized = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let Some(after_open) = normalized
        .strip_prefix("---\n")
        .or_else(|| normalized.strip_prefix("---\r\n"))
    else {
        return (None, normalized);
    };

    let mut offset = 0usize;
    for line in after_open.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == "---" {
            let fm = &after_open[..offset];
            let body = &after_open[offset + line.len()..];
            return (Some(fm), body);
        }
        offset += line.len();
    }
    (None, normalized)
}

fn derive_default_adr_uid(rel_path: &str) -> String {
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("adr");
    let sanitized: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("ADR-{}", sanitized.trim_matches('-'))
}

fn compute_optional_adr_signature(
    uid: &str,
    body_hash: &str,
    _signer: Option<&str>,
    sign_key: Option<&Path>,
) -> io::Result<Option<String>> {
    let Some(key_path) = sign_key else {
        return Ok(None);
    };
    let mut opts = OpenOptions::new();
    opts.read(true).custom_flags(ADR_O_NOFOLLOW | ADR_O_NONBLOCK);
    let f = opts.open(key_path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("signing key path is not a regular file: {}", key_path.display()),
        ));
    }
    drop(f);
    cortex_core::sign_adr_ssh_keygen(key_path, uid, body_hash).map(Some)
}

/// Apply or refresh deterministic `HUMAN_VERIFIED` ADR frontmatter and `stamped_blake3` digest.
pub fn stamp_markdown_document(raw: &str, rel_path: &str, now_iso: &str) -> io::Result<(String, String, String)> {
    stamp_markdown_document_with_sig(raw, rel_path, now_iso, None, None)
}

/// Apply or refresh `HUMAN_VERIFIED` ADR frontmatter, `stamped_blake3`, and optional `cortex_sig`.
pub fn stamp_markdown_document_with_sig(
    raw: &str,
    rel_path: &str,
    now_iso: &str,
    signer: Option<&str>,
    sign_key: Option<&Path>,
) -> io::Result<(String, String, String)> {
    let (fm_opt, body) = split_markdown_frontmatter(raw);
    let canonical_body = body.trim();
    let body_hash = blake3::hash(canonical_body.as_bytes()).to_hex().to_string();

    let mut map: serde_yaml::Mapping = match fm_opt {
        Some(fm_str) if !fm_str.trim().is_empty() => serde_yaml::from_str(fm_str).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid YAML frontmatter in {rel_path}: {e}"),
            )
        })?,
        _ => serde_yaml::Mapping::new(),
    };

    let uid_key = serde_yaml::Value::String("uid".to_string());
    let uid = map
        .get(&uid_key)
        .and_then(serde_yaml::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_default_adr_uid(rel_path));

    map.insert(uid_key, serde_yaml::Value::String(uid.clone()));
    map.insert(
        serde_yaml::Value::String("epistemic_status".to_string()),
        serde_yaml::Value::String("HUMAN_VERIFIED".to_string()),
    );
    if !map.contains_key(serde_yaml::Value::String("reversibility".to_string())) {
        map.insert(
            serde_yaml::Value::String("reversibility".to_string()),
            serde_yaml::Value::String("one_way_door".to_string()),
        );
    }
    if !map.contains_key(serde_yaml::Value::String("sensitivity".to_string())) {
        map.insert(
            serde_yaml::Value::String("sensitivity".to_string()),
            serde_yaml::Value::String("shareable".to_string()),
        );
    }
    map.insert(
        serde_yaml::Value::String("cortex_stamp".to_string()),
        serde_yaml::Value::String(body_hash.clone()),
    );
    map.insert(
        serde_yaml::Value::String("stamped_blake3".to_string()),
        serde_yaml::Value::String(body_hash.clone()),
    );
    map.insert(
        serde_yaml::Value::String("stamped_at".to_string()),
        serde_yaml::Value::String(now_iso.to_string()),
    );
    if let Some(s_id) = signer.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert(
            serde_yaml::Value::String("cortex_signer".to_string()),
            serde_yaml::Value::String(s_id.to_string()),
        );
    }
    // Sign the body digest bound to the security-relevant frontmatter (`title`, `node_type`,
    // `reversibility`, `sensitivity`), canonicalized exactly as `md_sync` will parse it.
    let unsigned_yaml = serde_yaml::to_string(&map)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let unsigned_rendered = format!(
        "---\n{}\n---\n\n{canonical_body}\n",
        unsigned_yaml.strip_prefix("---\n").unwrap_or(&unsigned_yaml).trim_end()
    );
    let unsigned_parsed = cortex_core::parse_markdown_adr(&unsigned_rendered)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let bound_digest =
        cortex_core::adr_frontmatter_signing_digest(&unsigned_parsed.frontmatter, &body_hash);
    if let Some(sig) = compute_optional_adr_signature(&uid, &bound_digest, signer, sign_key)? {
        map.insert(
            serde_yaml::Value::String("cortex_sig".to_string()),
            serde_yaml::Value::String(sig),
        );
    }

    let yaml_str = serde_yaml::to_string(&map)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let clean_yaml = yaml_str
        .strip_prefix("---\n")
        .unwrap_or(&yaml_str)
        .trim_end();

    let rendered = format!("---\n{clean_yaml}\n---\n\n{canonical_body}\n");
    cortex_core::parse_markdown_adr(&rendered)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((rendered, uid, body_hash))
}

/// Stamp staged `.md` ADR files inside `workspace_root`, aborting cleanly if ANY staged `.md`
/// file also has unstaged working-tree edits (`git add -p` partial staging guard).
pub fn stamp_staged_adr_files(workspace_root: &Path, now_iso: &str) -> io::Result<AdrStampReport> {
    stamp_staged_adr_files_with_sig(workspace_root, now_iso, None, None)
}

/// Stamp staged `.md` ADR files with optional `--signer` / `--sign-key` signature attachment.
pub fn stamp_staged_adr_files_with_sig(
    workspace_root: &Path,
    now_iso: &str,
    signer: Option<&str>,
    sign_key: Option<&Path>,
) -> io::Result<AdrStampReport> {
    let staged_all = run_git_lines(
        workspace_root,
        &["diff", "--cached", "--name-only", "--diff-filter=ACMR"],
    )?;
    let unstaged_set: BTreeSet<String> =
        run_git_lines(workspace_root, &["diff", "--name-only"])?
            .into_iter()
            .collect();

    let staged_md: Vec<String> = staged_all
        .into_iter()
        .filter(|p| {
            Path::new(p)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        })
        .collect();

    if staged_md.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NO_STAGED_ADR_FILES: stage one or more .md ADR files with `git add` before running `cortex adr stamp --staged`",
        ));
    }

    // Partial-staging check BEFORE touching any file on disk or in the Git index.
    let partially_staged: Vec<&str> = staged_md
        .iter()
        .map(String::as_str)
        .filter(|rel| unstaged_set.contains(*rel))
        .collect();
    if !partially_staged.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "PARTIAL_STAGING_DETECTED: refusing to stamp partially-staged .md files with unstaged working-tree edits ({}); stage or stash working-tree hunks first",
                partially_staged.join(", ")
            ),
        ));
    }

    let mut items = Vec::with_capacity(staged_md.len());
    for rel_str in &staged_md {
        let rel_path = verify_safe_relative_md_path(rel_str)?;
        let raw = read_regular_file_nofollow(workspace_root, rel_path)?;
        let (stamped_doc, uid, body_blake3) =
            stamp_markdown_document_with_sig(&raw, rel_str, now_iso, signer, sign_key)?;
        write_regular_file_atomic_nofollow(workspace_root, rel_path, &stamped_doc)?;
        let _ = run_git_lines(workspace_root, &["add", "--", rel_str])?;
        items.push(StampedAdrItem {
            relative_path: rel_str.clone(),
            uid,
            body_blake3,
        });
    }

    Ok(AdrStampReport { stamped: items })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_staged_rejects_partial_staging_and_stamps_clean_staged_adr() {
        let tmp = std::env::temp_dir().join(format!("cx-adr-stamp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("_cortex/decisions")).expect("mkdir");

        for g in [
            &["init", "-q"][..],
            &["config", "user.email", "test@cortex.local"][..],
            &["config", "user.name", "Cortex Test"][..],
        ] {
            let _ = Command::new("git").current_dir(&tmp).args(g).status();
        }

        let adr_file = tmp.join("_cortex/decisions/001-sqlite-wal.md");
        fs::write(&adr_file, "# Use WAL mode\n\nAll pools enforce WAL.\n").expect("write v1");
        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["add", "_cortex/decisions/001-sqlite-wal.md"])
            .status()
            .expect("git add");

        // Append unstaged working-tree edit to simulate partial staging (`git add -p`).
        fs::write(
            &adr_file,
            "# Use WAL mode\n\nAll pools enforce WAL.\nUnstaged draft line.\n",
        )
        .expect("write unstaged hunk");

        let err = stamp_staged_adr_files(&tmp, "2026-11-15T12:00:00Z")
            .expect_err("must reject partially-staged .md file");
        assert!(err.to_string().contains("PARTIAL_STAGING_DETECTED"));

        // Stage the remaining edit cleanly and verify stamping succeeds.
        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["add", "_cortex/decisions/001-sqlite-wal.md"])
            .status()
            .expect("git add full");
        let report =
            stamp_staged_adr_files(&tmp, "2026-11-15T12:00:00Z").expect("clean stamp must pass");
        assert_eq!(report.stamped.len(), 1);
        assert_eq!(report.stamped[0].uid, "ADR-001-SQLITE-WAL");

        let stamped_text = fs::read_to_string(&adr_file).expect("read stamped");
        assert!(stamped_text.contains("epistemic_status: HUMAN_VERIFIED"));
        assert!(stamped_text.contains(&report.stamped[0].body_blake3));
        assert!(stamped_text.ends_with('\n') && !stamped_text.ends_with("\n\n"));

        // Verify `#39` + `NV-2`: canonical `body.trim()` digest and uppercase `.MD` extension support.
        let expected_hash = blake3::hash(
            "# Use WAL mode\n\nAll pools enforce WAL.\nUnstaged draft line.".as_bytes(),
        )
        .to_hex()
        .to_string();
        assert_eq!(report.stamped[0].body_blake3, expected_hash);

        let upper_adr = tmp.join("_cortex/decisions/002-UPPER.MD");
        fs::write(&upper_adr, "# Uppercase ADR\n\nCanonical body.\n\n").expect("write .MD");
        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["add", "_cortex/decisions/002-UPPER.MD"])
            .status()
            .expect("git add .MD");
        let upper_rep =
            stamp_staged_adr_files(&tmp, "2026-11-15T12:05:00Z").expect("stamp uppercase .MD");
        assert!(upper_rep.stamped.iter().any(|i| i.relative_path.ends_with("002-UPPER.MD")));

        let _ = fs::remove_dir_all(&tmp);
    }
}
