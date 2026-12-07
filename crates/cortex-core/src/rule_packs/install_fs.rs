//! `O_NOFOLLOW` destination overwrite guards, case-insensitive sibling scanners, and atomic
//! in-memory rollback ledger for `RulePackManifest` installation (`ADR-0025` §2.1–§2.3).

#![forbid(unsafe_code)]

use super::receipts::map_pack_io_err;
use super::{RulePackError, verify_no_symlink_chain};
use crate::fs_safe::{open_read_nofollow, read_bytes_nofollow, write_atomic_nofollow_mode};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::{fs, io};

struct FileSnapshot {
    path: PathBuf,
    prior_bytes: Option<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct RollbackLedger {
    entries: Vec<FileSnapshot>,
    recorded: HashSet<PathBuf>,
}

impl RollbackLedger {
    pub(super) fn snapshot_and_write(
        &mut self,
        path: &Path,
        bytes: &[u8],
        max_snap_bytes: usize,
    ) -> Result<(), RulePackError> {
        verify_no_symlink_chain(path).map_err(RulePackError::Tamper)?;
        if !self.recorded.contains(path) {
            let prior_bytes = match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(RulePackError::Tamper(format!(
                            "POLICY_TAMPER_DETECTED: refusing non-regular target `{}`",
                            path.display()
                        )));
                    }
                    let old = read_bytes_nofollow(path, max_snap_bytes)
                        .map_err(|e| map_pack_io_err("snapshot pre-overwrite file", path, e))?;
                    Some(old)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(map_pack_io_err("stat target before write", path, e)),
            };
            self.recorded.insert(path.to_path_buf());
            self.entries.push(FileSnapshot {
                path: path.to_path_buf(),
                prior_bytes,
            });
        }
        write_atomic_nofollow_mode(path, bytes, 0o644, 0o755)
            .map_err(|e| map_pack_io_err("write artifact", path, e))
    }

    pub(super) fn snapshot_and_remove(
        &mut self,
        path: &Path,
        max_snap_bytes: usize,
    ) -> Result<(), RulePackError> {
        verify_no_symlink_chain(path).map_err(RulePackError::Tamper)?;
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(map_pack_io_err("stat stale sibling before remove", path, e)),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing to remove non-regular stale sibling `{}`",
                path.display()
            )));
        }
        if !self.recorded.contains(path) {
            let old = read_bytes_nofollow(path, max_snap_bytes)
                .map_err(|e| map_pack_io_err("snapshot stale sibling before remove", path, e))?;
            self.recorded.insert(path.to_path_buf());
            self.entries.push(FileSnapshot {
                path: path.to_path_buf(),
                prior_bytes: Some(old),
            });
        }
        fs::remove_file(path).map_err(|e| map_pack_io_err("remove stale sibling", path, e))
    }

    pub(super) fn rollback(self) {
        for snap in self.entries.into_iter().rev() {
            match snap.prior_bytes {
                Some(old) => {
                    let _ = write_atomic_nofollow_mode(&snap.path, &old, 0o644, 0o755);
                }
                None => {
                    let _ = fs::remove_file(&snap.path);
                }
            }
        }
    }
}

pub(super) fn guard_destination_nofollow(
    path: &Path,
    kind_label: &str,
    allow_overwrite: bool,
) -> Result<(), RulePackError> {
    verify_no_symlink_chain(path).map_err(RulePackError::Tamper)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink or non-regular existing {kind_label} `{}`",
                    path.display()
                )));
            }
            // Verify leaf descriptor open via `O_NOFOLLOW | O_NONBLOCK`.
            let _ = open_read_nofollow(path)
                .map_err(|e| map_pack_io_err("open existing target", path, e))?;
            if !allow_overwrite {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing to overwrite existing {kind_label} `{}` without explicit --force authorization",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(RulePackError::IoOrUsage(format!(
            "failed inspecting existing {kind_label} `{}`: {e}",
            path.display()
        ))),
    }
}

/// List direct entries in `dir` without following symlinks, returning `(utf8_file_name, path)` pairs
/// in deterministic sorted order (or an empty vec when `dir` does not yet exist).
pub(super) fn list_dir_entries_nofollow(
    dir: &Path,
    kind_label: &str,
) -> Result<Vec<(String, PathBuf)>, RulePackError> {
    verify_no_symlink_chain(dir).map_err(RulePackError::Tamper)?;
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(map_pack_io_err(&format!("stat {kind_label}"), dir, e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: `{}` must be a real non-symlink directory",
                    dir.display()
                )));
            }
        }
    }
    let mut out = Vec::new();
    for entry_res in fs::read_dir(dir)
        .map_err(|e| RulePackError::IoOrUsage(format!("read_dir `{}`: {e}", dir.display())))?
    {
        let entry = entry_res.map_err(|e| RulePackError::IoOrUsage(e.to_string()))?;
        let path = entry.path();
        if let Some(name) = entry.file_name().to_str() {
            out.push((name.to_string(), path));
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}
