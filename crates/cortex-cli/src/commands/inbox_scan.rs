//! Fail-closed read-only scanners and zero-sidecar SQLite queue readers for `cortex inbox`
//! (`ADR-20261226-DEAFC9`).

#![forbid(unsafe_code)]

use cortex_core::adr_health::{
    OpenRoOutcome, is_os_sandbox_eperm_io as core_is_os_sandbox_eperm_io,
    is_os_sandbox_eperm_msg as core_is_os_sandbox_eperm_msg, open_sqlite_readonly_wal_safe,
};
use cortex_core::adr_registry::{
    AdrLockfile, AdrRegistryError, MAX_ADR_FILE_BYTES, read_adr_bytes_nofollow,
};
use cortex_core::db::shadow_ops::canonicalize_shadow_utc_iso;
use cortex_core::fs_safe::is_macos_os_root_symlink;
use cortex_core::is_unverified_shadow_session_id;
use cortex_core::schema_v5::SHADOW_MAX_ROWS_PER_NAMESPACE;
use cortex_core::util::truncate_utf8_word_boundary;
use rusqlite::{Connection, params};
use serde::Serialize;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

pub(crate) const MAX_INBOX_HITL_ITEMS: usize = 256;
const MAX_ADR_WALK_DEPTH: usize = 8;
const MAX_ADR_WALK_FILES: usize = 2048;
const SHADOW_EXCERPT_CHARS: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InboxScanErr {
    Tamper(String),
    SandboxRestricted(String),
    Usage(String),
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxPendingHitlItem {
    pub(crate) mutation_id: String,
    pub(crate) target_uid: String,
    pub(crate) target_title: String,
    pub(crate) requested_action: String,
    pub(crate) reversibility: String,
    pub(crate) actor: String,
    pub(crate) reason: String,
    pub(crate) created_at: String,
    pub(crate) stale: bool,
    pub(crate) approvals_count: usize,
    pub(crate) recommended_command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reject_command: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxProvisionalAdrItem {
    pub(crate) path: String,
    pub(crate) reason: String,
    pub(crate) locked_quarantine: bool,
    pub(crate) recommended_command: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxShadowItem {
    pub(crate) candidate_id: String,
    pub(crate) hit_count: i64,
    pub(crate) verified: bool,
    pub(crate) decision_score: f64,
    pub(crate) expires_at: String,
    pub(crate) excerpt: String,
    pub(crate) show_command: String,
    pub(crate) stage_command: String,
    pub(crate) dismiss_command: String,
}

#[derive(Debug, Default)]
pub(crate) struct InboxDbQueues {
    pub(crate) status: String,
    pub(crate) detail: Option<String>,
    pub(crate) pending_hitl: Vec<InboxPendingHitlItem>,
    pub(crate) pending_hitl_total: usize,
    pub(crate) pending_hitl_truncated: bool,
    pub(crate) corroborated_shadow: Vec<InboxShadowItem>,
    pub(crate) single_hit_shadow_count: usize,
}

pub(crate) fn is_os_sandbox_eperm_io(err: &io::Error) -> bool {
    core_is_os_sandbox_eperm_io(err)
}

pub(crate) fn is_os_sandbox_eperm_msg(msg: &str) -> bool {
    core_is_os_sandbox_eperm_msg(msg)
}

/// Shell-safe POSIX single-quoted literal (`'` escaped as `'\''`).
pub(crate) fn shell_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Keep clean identifier tokens unquoted; single-quote anything containing spaces or shell metacharacters.
pub(crate) fn shell_safe_arg(raw: &str) -> String {
    if !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        raw.to_string()
    } else {
        shell_single_quote(raw)
    }
}

fn ends_with_md_bytes_ci(raw: &[u8]) -> bool {
    let ends = |suffix: &[u8]| {
        raw.len() >= suffix.len()
            && raw[raw.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    };
    ends(b".md") || ends(b".markdown")
}

/// Validate a raw CLI path against empty, `${workspaceFolder}`, NUL, and `..`, anchor relative
/// paths to `cwd`, and walk every existing ancestor-to-leaf component via `fs::symlink_metadata`
/// without swallowing unexpected stat errors.
pub(crate) fn validate_anchored_path_nofollow(
    raw: &Path,
    label: &str,
) -> Result<PathBuf, InboxScanErr> {
    let raw_bytes = raw.as_os_str().as_bytes();
    let trimmed = raw.to_string_lossy();
    if raw_bytes.is_empty()
        || trimmed.trim().is_empty()
        || trimmed.trim() == "${workspaceFolder}"
        || raw_bytes.contains(&0)
    {
        return Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: invalid or empty `{label}` path"
        )));
    }
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing parent traversal (`..`) in `{label}` path `{}`",
            raw.display()
        )));
    }
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| {
            if is_os_sandbox_eperm_io(&e) {
                InboxScanErr::SandboxRestricted(format!("sandbox EPERM reading cwd: {e}"))
            } else {
                InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: failed resolving cwd for `{label}`: {e}"
                ))
            }
        })?;
        cwd.join(raw)
    };

    let comps: Vec<Component<'_>> = abs.components().collect();
    let last_idx = comps.len().saturating_sub(1);
    let mut acc = PathBuf::new();
    for (idx, comp) in comps.iter().enumerate() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_macos_os_root_symlink(&acc) {
                    return Err(InboxScanErr::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlinked `{label}` path component `{}`",
                        acc.display()
                    )));
                }
                if idx < last_idx && !meta.is_dir() && !is_macos_os_root_symlink(&acc) {
                    return Err(InboxScanErr::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: non-directory ancestor `{}` in `{label}` path",
                        acc.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                    acc.display()
                )));
            }
            Err(e) if is_os_sandbox_eperm_io(&e) => {
                return Err(InboxScanErr::SandboxRestricted(format!(
                    "sandbox EPERM inspecting `{}`: {e}",
                    acc.display()
                )));
            }
            Err(e) => {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: failed stating `{label}` component `{}`: {e}",
                    acc.display()
                )));
            }
        }
    }
    Ok(abs)
}

fn check_adr_lock_entries(
    ws: &Path,
    expected_euid: u32,
) -> Result<BTreeSet<String>, InboxScanErr> {
    let cortex_dir = ws.join("_cortex");
    match fs::symlink_metadata(&cortex_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(InboxScanErr::Tamper(
                "POLICY_TAMPER_DETECTED: symlink loop at `_cortex`".to_string(),
            ));
        }
        Err(e) if is_os_sandbox_eperm_io(&e) => {
            return Err(InboxScanErr::SandboxRestricted(format!(
                "sandbox EPERM inspecting `_cortex`: {e}"
            )));
        }
        Err(e) => {
            return Err(InboxScanErr::Tamper(format!(
                "POLICY_TAMPER_DETECTED: failed stating `_cortex`: {e}"
            )));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(InboxScanErr::Tamper(
                "POLICY_TAMPER_DETECTED: `_cortex` must be a real non-symlink directory"
                    .to_string(),
            ));
        }
        Ok(meta) if meta.uid() != expected_euid => {
            return Err(InboxScanErr::Tamper(format!(
                "POLICY_TAMPER_DETECTED: `_cortex` owned by foreign UID {} (expected {expected_euid})",
                meta.uid()
            )));
        }
        Ok(_) => {}
    }

    let lock_path = cortex_dir.join("adr.lock");
    match AdrLockfile::load_nofollow(&lock_path) {
        Ok(None) => Ok(BTreeSet::new()),
        Ok(Some(lock)) => Ok(lock
            .entries
            .values()
            .map(|e| e.file_name.to_ascii_lowercase())
            .collect()),
        Err(err) => {
            let msg = err.to_string();
            if is_os_sandbox_eperm_msg(&msg) {
                Err(InboxScanErr::SandboxRestricted(msg))
            } else {
                Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: invalid or tampered `_cortex/adr.lock`: {msg}"
                )))
            }
        }
    }
}

fn verify_adr_subdir(
    path: &Path,
    rel: &str,
    expected_euid: u32,
) -> Result<bool, InboxScanErr> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: symlink loop at `{rel}`"
        ))),
        Err(e) if is_os_sandbox_eperm_io(&e) => Err(InboxScanErr::SandboxRestricted(format!(
            "sandbox EPERM inspecting `{rel}`: {e}"
        ))),
        Err(e) => Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: failed stating `{rel}`: {e}"
        ))),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(InboxScanErr::Tamper(
            format!("POLICY_TAMPER_DETECTED: `{rel}` must be a real non-symlink directory"),
        )),
        Ok(meta) if meta.uid() != expected_euid => Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: `{rel}` owned by foreign UID {} (expected {expected_euid})",
            meta.uid()
        ))),
        Ok(_) => Ok(true),
    }
}

fn classify_provisional_frontmatter(raw: &str) -> Option<String> {
    match crate::adr::split_markdown_frontmatter(raw) {
        (None, _) => Some("missing YAML frontmatter (unsealed)".to_string()),
        (Some(fm_raw), _) => match serde_yaml::from_str::<serde_yaml::Mapping>(fm_raw) {
            Err(_) => Some("unparseable YAML frontmatter (unsealed)".to_string()),
            Ok(map) => {
                let status = map
                    .get(serde_yaml::Value::String("epistemic_status".to_string()))
                    .and_then(serde_yaml::Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let has_stamp = ["stamped_blake3", "body_blake3"].iter().any(|k| {
                    map.get(serde_yaml::Value::String((*k).to_string()))
                        .and_then(serde_yaml::Value::as_str)
                        .map(str::trim)
                        .is_some_and(|v| !v.is_empty())
                });
                if status.is_empty() || status.eq_ignore_ascii_case("PROVISIONAL") {
                    Some("epistemic_status=PROVISIONAL".to_string())
                } else if !has_stamp {
                    Some("missing stamped_blake3/body_blake3".to_string())
                } else {
                    None
                }
            }
        },
    }
}

struct AdrWalkCtx<'a> {
    expected_euid: u32,
    is_decisions_root: bool,
    locked_names: &'a BTreeSet<String>,
    team_mode: bool,
    visited_files: usize,
    out: Vec<InboxProvisionalAdrItem>,
}

fn inspect_adr_markdown_entry(
    full: &Path,
    os_name: &OsString,
    rel_prefix: &str,
    rel_disp: &str,
    meta: &fs::Metadata,
    ctx: &mut AdrWalkCtx<'_>,
) -> Result<(), InboxScanErr> {
    if !ends_with_md_bytes_ci(os_name.as_bytes()) {
        return Ok(());
    }
    let Some(name) = os_name.to_str() else {
        return Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: non-UTF-8 ADR filename `{rel_disp}`"
        )));
    };
    let low = name.to_ascii_lowercase();
    if low == "readme.md" || low == "index.md" {
        return Ok(());
    }
    let rel = format!("{rel_prefix}/{name}");
    if !meta.file_type().is_file() {
        return Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: `{rel}` is not a regular file"
        )));
    }
    if meta.uid() != ctx.expected_euid {
        return Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: `{rel}` owned by foreign UID {} (expected {})",
            meta.uid(),
            ctx.expected_euid
        )));
    }
    ctx.visited_files += 1;
    if ctx.visited_files > MAX_ADR_WALK_FILES {
        return Err(InboxScanErr::Usage(format!(
            "ADR directory scan exceeded {MAX_ADR_WALK_FILES} file limit"
        )));
    }
    let bytes = read_adr_bytes_nofollow(full, MAX_ADR_FILE_BYTES).map_err(|e| {
        let msg = e.to_string();
        if is_os_sandbox_eperm_msg(&msg) {
            InboxScanErr::SandboxRestricted(msg)
        } else if matches!(e, AdrRegistryError::Tamper(_)) {
            InboxScanErr::Tamper(msg)
        } else {
            InboxScanErr::Usage(msg)
        }
    })?;
    if bytes.len() > MAX_ADR_FILE_BYTES {
        return Err(InboxScanErr::Usage(format!(
            "ADR `{rel}` exceeds {MAX_ADR_FILE_BYTES}-byte limit"
        )));
    }
    if bytes.contains(&0) {
        return Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: NUL byte in ADR `{rel}`"
        )));
    }
    let raw = String::from_utf8(bytes)
        .map_err(|e| InboxScanErr::Usage(format!("invalid UTF-8 in ADR `{rel}`: {e}")))?;
    if let Some(reason) = classify_provisional_frontmatter(&raw) {
        let lock_key = rel
            .strip_prefix("_cortex/decisions/")
            .unwrap_or(&low)
            .to_ascii_lowercase();
        let locked_quarantine = ctx.is_decisions_root && ctx.locked_names.contains(&lock_key);
        let quoted = shell_single_quote(&rel);
        let stamp_flags = if ctx.team_mode {
            " --signer <HANDLE> --sign-key <SSH_KEY>"
        } else {
            ""
        };
        let recommended_command = if locked_quarantine {
            format!(
                "cortex adr new-id && cp {quoted} docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md && git add docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md && cortex adr stamp --staged{stamp_flags}"
            )
        } else {
            format!("git add {quoted} && cortex adr stamp --staged{stamp_flags}")
        };
        ctx.out.push(InboxProvisionalAdrItem {
            path: rel,
            reason,
            locked_quarantine,
            recommended_command,
        });
    }
    Ok(())
}

fn walk_adr_dir_fail_closed(
    dir_path: &Path,
    rel_prefix: &str,
    depth: usize,
    ctx: &mut AdrWalkCtx<'_>,
) -> Result<(), InboxScanErr> {
    let rd = fs::read_dir(dir_path).map_err(|e| {
        if is_os_sandbox_eperm_io(&e) {
            InboxScanErr::SandboxRestricted(format!("sandbox EPERM reading `{rel_prefix}`: {e}"))
        } else {
            InboxScanErr::Tamper(format!(
                "POLICY_TAMPER_DETECTED: failed reading `{rel_prefix}`: {e}"
            ))
        }
    })?;
    let mut os_names: Vec<OsString> = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| {
            if is_os_sandbox_eperm_io(&e) {
                InboxScanErr::SandboxRestricted(format!(
                    "sandbox EPERM iterating `{rel_prefix}`: {e}"
                ))
            } else {
                InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: failed iterating `{rel_prefix}`: {e}"
                ))
            }
        })?;
        os_names.push(entry.file_name());
    }
    os_names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

    for os_name in os_names {
        let full = dir_path.join(&os_name);
        let rel_disp = format!("{rel_prefix}/{}", os_name.to_string_lossy());
        let meta = fs::symlink_metadata(&full).map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: symlink loop at `{rel_disp}`"
                ))
            } else if is_os_sandbox_eperm_io(&e) {
                InboxScanErr::SandboxRestricted(format!("sandbox EPERM stating `{rel_disp}`: {e}"))
            } else {
                InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: failed stating `{rel_disp}`: {e}"
                ))
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(InboxScanErr::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing symlink `{rel_disp}` in ADR directory"
            )));
        }
        if meta.is_dir() {
            if meta.uid() != ctx.expected_euid {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: directory `{rel_disp}` owned by foreign UID {} (expected {})",
                    meta.uid(),
                    ctx.expected_euid
                )));
            }
            if depth >= MAX_ADR_WALK_DEPTH {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: ADR directory depth exceeds max ({MAX_ADR_WALK_DEPTH}) at `{rel_disp}`"
                )));
            }
            let Some(dir_name) = os_name.to_str() else {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: non-UTF-8 directory name `{rel_disp}` in ADR directory"
                )));
            };
            let rel = format!("{rel_prefix}/{dir_name}");
            walk_adr_dir_fail_closed(&full, &rel, depth + 1, ctx)?;
            continue;
        }
        inspect_adr_markdown_entry(&full, &os_name, rel_prefix, &rel_disp, &meta, ctx)?;
    }
    Ok(())
}

/// Fail-closed recursive `O_NOFOLLOW` scanner over `docs/adr/` and `_cortex/decisions/` enforcing
/// `64 KiB` (`MAX_ADR_FILE_BYTES`), regular-file + EUID ownership, and `_cortex/adr.lock` integrity.
pub(crate) fn scan_provisional_adrs_fail_closed(
    ws: &Path,
    expected_euid: u32,
    team_mode: bool,
) -> Result<Vec<InboxProvisionalAdrItem>, InboxScanErr> {
    let locked_names = check_adr_lock_entries(ws, expected_euid)?;
    let mut ctx = AdrWalkCtx {
        expected_euid,
        is_decisions_root: false,
        locked_names: &locked_names,
        team_mode,
        visited_files: 0,
        out: Vec::new(),
    };

    if verify_adr_subdir(&ws.join("docs"), "docs", expected_euid)?
        && verify_adr_subdir(&ws.join("docs/adr"), "docs/adr", expected_euid)?
    {
        walk_adr_dir_fail_closed(&ws.join("docs/adr"), "docs/adr", 0, &mut ctx)?;
    }

    if verify_adr_subdir(&ws.join("_cortex"), "_cortex", expected_euid)?
        && verify_adr_subdir(
            &ws.join("_cortex/decisions"),
            "_cortex/decisions",
            expected_euid,
        )?
    {
        ctx.is_decisions_root = true;
        walk_adr_dir_fail_closed(
            &ws.join("_cortex/decisions"),
            "_cortex/decisions",
            0,
            &mut ctx,
        )?;
    }
    Ok(ctx.out)
}

fn sqlite_table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![table],
        |r| r.get::<_, i64>(0),
    )
    .map(|v| v != 0)
}

fn build_hitl_commands(
    mutation_id: &str,
    requested_action: &str,
    stale: bool,
    team_mode: bool,
) -> (String, Option<String>) {
    let safe_id = shell_safe_arg(mutation_id);
    let approvable = !stale
        && matches!(
            requested_action,
            "PROMOTE_TEACH_RULE" | "DEPRECATE" | "ARCHIVE"
        );
    let reject_cmd = if team_mode {
        format!(
            "cortex reject {safe_id} --signer <HANDLE> --sign-key <SSH_KEY> --reason '<REASON>'"
        )
    } else {
        format!("cortex reject {safe_id} --reason '<REASON>'")
    };
    if !approvable {
        return (reject_cmd, None);
    }
    let approve_cmd = if team_mode {
        if requested_action == "PROMOTE_TEACH_RULE" {
            format!(
                "cortex approve {safe_id} --reviewer <HANDLE> --sign-key <SSH_KEY> --sensitivity shareable"
            )
        } else {
            format!("cortex approve {safe_id} --reviewer <HANDLE> --sign-key <SSH_KEY>")
        }
    } else if requested_action == "PROMOTE_TEACH_RULE" {
        format!("cortex approve {safe_id} --sensitivity shareable")
    } else {
        format!("cortex approve {safe_id}")
    };
    (approve_cmd, Some(reject_cmd))
}

fn query_pending_hitl_queue(
    conn: &Connection,
    namespace: &str,
    team_mode: bool,
) -> Result<(Vec<InboxPendingHitlItem>, usize, bool), String> {
    let has_hitl = sqlite_table_exists(conn, "pending_hitl_mutations").map_err(|e| e.to_string())?;
    let has_nodes = sqlite_table_exists(conn, "nodes").map_err(|e| e.to_string())?;
    if !has_hitl || !has_nodes {
        return Ok((Vec::new(), 0, false));
    }
    let has_approvals = sqlite_table_exists(conn, "hitl_approvals").map_err(|e| e.to_string())?;
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*)
             FROM pending_hitl_mutations m
             INNER JOIN nodes n
               ON n.namespace = m.target_namespace
              AND n.uid = m.target_uid
             WHERE m.status = 'PENDING'
               AND (m.target_namespace = ?1
                    OR (LENGTH(m.target_namespace) > LENGTH(?1) + 2
                        AND SUBSTR(m.target_namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))",
            params![namespace],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let total_usize = total.max(0) as usize;
    if total_usize == 0 {
        return Ok((Vec::new(), 0, false));
    }

    let mut stmt = conn
        .prepare(
            "SELECT m.mutation_id, m.target_uid, m.target_rev_seq, n.rev_seq,
                    COALESCE(n.title, ''), COALESCE(n.reversibility, 'two_way_door'),
                    m.requested_action, m.actor, m.reason, m.created_at
             FROM pending_hitl_mutations m
             INNER JOIN nodes n
               ON n.namespace = m.target_namespace
              AND n.uid = m.target_uid
             WHERE m.status = 'PENDING'
               AND (m.target_namespace = ?1
                    OR (LENGTH(m.target_namespace) > LENGTH(?1) + 2
                        AND SUBSTR(m.target_namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))
             ORDER BY m.created_at DESC, m.mutation_id ASC
             LIMIT ?2",
        )
        .map_err(|e| e.to_string())?;

    let rows = stmt
        .query_map(params![namespace, MAX_INBOX_HITL_ITEMS as i64], |r| {
            let mutation_id: String = r.get(0)?;
            let target_uid: String = r.get(1)?;
            let target_rev: i64 = r.get(2)?;
            let current_rev: i64 = r.get(3)?;
            let target_title: String = r.get(4)?;
            let reversibility: String = r.get(5)?;
            let requested_action: String = r.get(6)?;
            let actor: String = r.get(7)?;
            let reason: String = r.get(8)?;
            let created_at: String = r.get(9)?;
            Ok((
                mutation_id,
                target_uid,
                target_rev != current_rev,
                target_title,
                reversibility,
                requested_action,
                actor,
                reason,
                created_at,
            ))
        })
        .map_err(|e| e.to_string())?;

    let mut out = Vec::new();
    for row in rows {
        let (
            mutation_id,
            target_uid,
            stale,
            target_title,
            reversibility,
            requested_action,
            actor,
            reason,
            created_at,
        ) = row.map_err(|e| e.to_string())?;
        let approvals_count = if has_approvals {
            conn.query_row(
                "SELECT COUNT(*) FROM hitl_approvals WHERE mutation_id = ?1",
                params![&mutation_id],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize
        } else {
            0
        };
        let (recommended_command, reject_command) =
            build_hitl_commands(&mutation_id, &requested_action, stale, team_mode);
        out.push(InboxPendingHitlItem {
            mutation_id,
            target_uid,
            target_title,
            requested_action,
            reversibility,
            actor,
            reason,
            created_at,
            stale,
            approvals_count,
            recommended_command,
            reject_command,
        });
    }
    let truncated = total_usize > out.len();
    Ok((out, total_usize, truncated))
}

fn query_shadow_queue(
    conn: &Connection,
    namespace: &str,
    now_iso: &str,
) -> Result<(Vec<InboxShadowItem>, usize), String> {
    if !sqlite_table_exists(conn, "shadow_rule_candidates").map_err(|e| e.to_string())? {
        return Ok((Vec::new(), 0));
    }
    let canon_now = canonicalize_shadow_utc_iso(now_iso).map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare(
            "SELECT candidate_id, text, hit_count, decision_score, first_session_id, expires_at
             FROM shadow_rule_candidates
             WHERE namespace = ?1
               AND expires_at > ?2
               AND promoted_mutation_id IS NULL
             ORDER BY hit_count DESC, decision_score DESC, candidate_id ASC
             LIMIT ?3",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(
            params![namespace, canon_now, SHADOW_MAX_ROWS_PER_NAMESPACE as i64],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, f64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            },
        )
        .map_err(|e| e.to_string())?;

    let mut corroborated = Vec::new();
    let mut single_hit_count = 0usize;
    for row in rows {
        let (candidate_id, text, hit_count, decision_score, first_session_id, expires_at) =
            row.map_err(|e| e.to_string())?;
        if hit_count < 2 {
            single_hit_count += 1;
            continue;
        }
        let verified = !is_unverified_shadow_session_id(&first_session_id);
        let excerpt = truncate_utf8_word_boundary(&text, SHADOW_EXCERPT_CHARS);
        let safe_id = shell_safe_arg(&candidate_id);
        corroborated.push(InboxShadowItem {
            show_command: format!("cortex consolidate --show-shadow {safe_id}"),
            stage_command: format!("cortex consolidate --stage-shadow {safe_id}"),
            dismiss_command: format!("cortex consolidate --dismiss-shadow {safe_id}"),
            candidate_id,
            hit_count,
            verified,
            decision_score: (decision_score * 10_000.0).round() / 10_000.0,
            expires_at,
            excerpt,
        });
    }
    Ok((corroborated, single_hit_count))
}

fn inspect_hot_journal_sidecar(
    db_path: &Path,
    expected_euid: u32,
) -> Result<Option<String>, InboxScanErr> {
    let mut journal_os = OsString::from(db_path.as_os_str());
    journal_os.push("-journal");
    let journal_path = PathBuf::from(journal_os);
    match fs::symlink_metadata(&journal_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
            journal_path.display()
        ))),
        Err(e) if is_os_sandbox_eperm_io(&e) => Err(InboxScanErr::SandboxRestricted(format!(
            "sandbox EPERM inspecting `{}`: {e}",
            journal_path.display()
        ))),
        Err(e) => Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: failed inspecting `{}`: {e}",
            journal_path.display()
        ))),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: `{}` must be a regular non-symlink file",
                    journal_path.display()
                )));
            }
            if meta.uid() != expected_euid {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
                    journal_path.display(),
                    meta.uid()
                )));
            }
            Ok(Some(format!(
                "hot rollback journal `{}` present; refusing immutable read — recover via `cortex serve`",
                journal_path.display()
            )))
        }
    }
}

fn inspect_db_and_wal_tamper(db_path: &Path, expected_euid: u32) -> Result<(), InboxScanErr> {
    let mut wal_os = OsString::from(db_path.as_os_str());
    wal_os.push("-wal");
    let mut shm_os = OsString::from(db_path.as_os_str());
    shm_os.push("-shm");
    let sidecars = [
        db_path.to_path_buf(),
        PathBuf::from(wal_os),
        PathBuf::from(shm_os),
    ];
    for p in sidecars {
        match fs::symlink_metadata(&p) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) if is_os_sandbox_eperm_io(&e) => continue,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                    p.display()
                )));
            }
            Err(e) => {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: failed inspecting `{}`: {e}",
                    p.display()
                )));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(InboxScanErr::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: `{}` must be a regular non-symlink file",
                        p.display()
                    )));
                }
                if meta.uid() != expected_euid {
                    return Err(InboxScanErr::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
                        p.display(),
                        meta.uid()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Strictly read-only, zero-sidecar SQLite reader for `cortex inbox`.
pub(crate) fn read_inbox_sqlite_queues(
    db_path: &Path,
    explicit_db: bool,
    namespace: &str,
    expected_euid: u32,
    team_mode: bool,
    now_iso: &str,
) -> Result<InboxDbQueues, InboxScanErr> {
    // Always verify `<db>`, `-wal`, and `-shm` tamper before `-journal` so `EXIT 78` preempts `64`/`77`.
    inspect_db_and_wal_tamper(db_path, expected_euid)?;
    match inspect_hot_journal_sidecar(db_path, expected_euid) {
        Ok(Some(detail)) => {
            return Ok(InboxDbQueues {
                status: "unreadable".to_string(),
                detail: Some(detail),
                ..InboxDbQueues::default()
            });
        }
        Ok(None) => {}
        Err(InboxScanErr::SandboxRestricted(msg)) => {
            return Ok(InboxDbQueues {
                status: "sandbox_restricted".to_string(),
                detail: Some(msg),
                ..InboxDbQueues::default()
            });
        }
        Err(err) => return Err(err),
    }

    let conn = match open_sqlite_readonly_wal_safe(db_path, expected_euid, false) {
        OpenRoOutcome::Opened(c) => c,
        OpenRoOutcome::Absent => {
            if explicit_db {
                return Err(InboxScanErr::Usage(format!(
                    "cortex.sqlite not found at `{}`",
                    db_path.display()
                )));
            }
            return Ok(InboxDbQueues {
                status: "absent".to_string(),
                ..InboxDbQueues::default()
            });
        }
        OpenRoOutcome::Tamper(msg) => return Err(InboxScanErr::Tamper(msg)),
        OpenRoOutcome::SandboxRestricted(msg) => {
            return Ok(InboxDbQueues {
                status: "sandbox_restricted".to_string(),
                detail: Some(msg),
                ..InboxDbQueues::default()
            });
        }
        OpenRoOutcome::Unreadable(msg) => {
            return Ok(InboxDbQueues {
                status: "unreadable".to_string(),
                detail: Some(msg),
                ..InboxDbQueues::default()
            });
        }
    };

    let (pending_hitl, pending_hitl_total, pending_hitl_truncated) =
        match query_pending_hitl_queue(&conn, namespace, team_mode) {
            Ok(v) => v,
            Err(e) => {
                return Ok(InboxDbQueues {
                    status: "unreadable".to_string(),
                    detail: Some(format!("failed querying pending_hitl_mutations: {e}")),
                    ..InboxDbQueues::default()
                });
            }
        };
    let (corroborated_shadow, single_hit_shadow_count) =
        match query_shadow_queue(&conn, namespace, now_iso) {
            Ok(v) => v,
            Err(e) => {
                return Ok(InboxDbQueues {
                    status: "unreadable".to_string(),
                    detail: Some(format!("failed querying shadow_rule_candidates: {e}")),
                    pending_hitl,
                    pending_hitl_total,
                    pending_hitl_truncated,
                    ..InboxDbQueues::default()
                });
            }
        };

    Ok(InboxDbQueues {
        status: "ok".to_string(),
        detail: None,
        pending_hitl,
        pending_hitl_total,
        pending_hitl_truncated,
        corroborated_shadow,
        single_hit_shadow_count,
    })
}
