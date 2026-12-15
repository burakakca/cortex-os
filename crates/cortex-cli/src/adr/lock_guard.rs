//! Guard blocking in-place `cortex adr stamp --staged` mutations on quarantined
//! `_cortex/decisions/*.md` files tracked in `_cortex/adr.lock` (`ADR-0025` §2.3 & §3.3).

#![forbid(unsafe_code)]

use cortex_core::adr_registry::AdrLockfile;
use std::collections::BTreeSet;
use std::io;
use std::path::Path;

fn is_quarantined_decisions_path(rel_str: &str) -> bool {
    let normalized = rel_str.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./");
    trimmed
        .to_ascii_lowercase()
        .starts_with("_cortex/decisions/")
}

/// Reject stamping any staged `.md` under `_cortex/decisions/` that is tracked in
/// `_cortex/adr.lock` (by filename or frontmatter `uid`), failing closed with
/// `POLICY_TAMPER_DETECTED` (`PermissionDenied` -> `EXIT 78`).
pub(crate) fn ensure_staged_adrs_not_lock_quarantined(
    workspace_root: &Path,
    staged_md: &[String],
) -> io::Result<()> {
    let candidate_paths: Vec<&String> = staged_md
        .iter()
        .filter(|rel| is_quarantined_decisions_path(rel))
        .collect();
    if candidate_paths.is_empty() {
        return Ok(());
    }

    let lock_path = workspace_root.join("_cortex").join("adr.lock");
    let lock_opt = AdrLockfile::load_nofollow(&lock_path).map_err(|err| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "POLICY_TAMPER_DETECTED: cannot verify `_cortex/adr.lock` while stamping under `_cortex/decisions/`: {err}"
            ),
        )
    })?;
    let Some(lock) = lock_opt else {
        return Ok(());
    };

    let locked_files: BTreeSet<String> = lock
        .entries
        .values()
        .map(|entry| entry.file_name.to_ascii_lowercase())
        .collect();
    let locked_uids: BTreeSet<String> = lock
        .entries
        .keys()
        .map(|uid| uid.to_ascii_lowercase())
        .collect();

    for rel_str in candidate_paths {
        let rel_path = super::verify_safe_relative_md_path(rel_str)?;
        let leaf_matches = rel_path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| locked_files.contains(&name.to_ascii_lowercase()));

        let uid_matches = if leaf_matches {
            true
        } else {
            let raw = super::read_regular_file_nofollow(workspace_root, rel_path)?;
            cortex_core::parse_markdown_adr(&raw)
                .ok()
                .and_then(|parsed| parsed.frontmatter.uid)
                .map(|uid| uid.trim().to_ascii_lowercase())
                .is_some_and(|uid| locked_uids.contains(&uid))
        };

        if leaf_matches || uid_matches {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing to stamp quarantined `{rel_str}` in-place because it is tracked in `_cortex/adr.lock` (mutating it in-place would break `cortex adr audit`); generate a repo-local UID via `cortex adr new-id`, copy and adapt `{rel_str}` into `docs/adr/ADR-XXXX-<slug>.md` (e.g. `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md`), keep `{rel_str}` intact in `_cortex/adr.lock`, then run `git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged`"
                ),
            ));
        }
    }

    Ok(())
}
