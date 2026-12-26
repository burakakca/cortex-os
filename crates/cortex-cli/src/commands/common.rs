//! Shared workspace, `$CORTEX_HOME`, logical namespace (`D5`), `CortexEngine`, and `O_NOFOLLOW`
//! file/stdin helpers for `cortex` CLI command handlers.

#![forbid(unsafe_code)]

use crate::exit_codes::CanonicalExitCode;
use crate::ipc::{
    current_euid, ensure_ws_cap_token_at_path, resolve_logical_workspace_namespace,
};
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use cortex_core::CortexEngine;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

pub use super::common_io::{
    parse_bounded_stdin_json, read_nofollow_utf8_bounded, read_nofollow_utf8_with_tamper_code,
    read_stdin_json_checked, read_stdin_json_value, StdinJsonRead, MAX_HOOK_STDIN_BYTES,
};
pub(crate) use super::common_io::emit_cli_json_error;
pub(super) use super::common_io::validate_explicit_sqlite_path;

pub fn resolve_workspace_or_cwd(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit {
        Some(p) => {
            let trimmed = p.to_string_lossy();
            let trimmed = trimmed.trim();
            if trimmed.is_empty() || trimmed == "${workspaceFolder}" {
                std::env::current_dir().map_err(|e| format!("failed to read current_dir: {e}"))
            } else {
                Ok(p)
            }
        }
        None => std::env::current_dir().map_err(|e| format!("failed to read current_dir: {e}")),
    }
}

pub fn resolve_home_dir_opt() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

pub fn try_resolve_cortex_home_dir_with_env(
    cortex_home_env: Option<&std::ffi::OsStr>,
    home_env: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, String> {
    if let Some(ch) = cortex_home_env.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(ch));
    }
    if let Some(home) = home_env.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home).join(".cortex"));
    }
    Err(
        "CORTEX_HOME and HOME are both unset; refusing world-shared /tmp/.cortex fallback (ADR-0002 TM-29)"
            .to_string(),
    )
}

pub fn try_resolve_cortex_home_dir() -> Result<PathBuf, String> {
    let ch = std::env::var_os("CORTEX_HOME");
    let home = std::env::var_os("HOME");
    try_resolve_cortex_home_dir_with_env(ch.as_deref(), home.as_deref())
}

pub(crate) fn uid_scoped_fallback_cortex_home() -> PathBuf {
    #[cfg(unix)]
    {
        std::env::temp_dir().join(format!("cortex-home-uid-{}", current_euid()))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join("cortex-home")
    }
}

pub fn resolve_cortex_home_dir() -> PathBuf {
    try_resolve_cortex_home_dir().unwrap_or_else(|_| uid_scoped_fallback_cortex_home())
}

pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        }
        Err(e) => Err(e),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlink or non-directory path: {}", dir.display()),
                ));
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        }
    }
}

fn ensure_private_dir_for_db_parent(parent: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::metadata(parent) {
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("database parent is not a directory: {}", parent.display()),
            ));
        }
        // Allow shared root-owned sticky temp roots (`/tmp`, `/private/tmp`) without `chmod`.
        if meta.uid() == 0 && (meta.mode() & 0o1000) != 0 {
            return Ok(());
        }
        if meta.uid() != current_euid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("database parent owned by foreign UID: {}", parent.display()),
            ));
        }
    }
    ensure_private_dir(parent)
}

pub fn resolve_cortex_db_path_no_create(explicit_db: Option<&Path>) -> PathBuf {
    match explicit_db {
        Some(p) => p.to_path_buf(),
        None => resolve_cortex_home_dir().join("cortex.sqlite"),
    }
}

pub fn resolve_canonical_preserving_tail(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty()
        || path.to_string_lossy().contains('\0')
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let mut cur = path;
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return Some(out);
        }
        tail.push(cur.file_name()?);
        cur = cur.parent()?;
    }
}

fn find_enclosing_project_roots(start: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut cur = start.to_path_buf();
    for _ in 0..32 {
        let has_marker = [".git", "_genesis", ".cortex"].iter().any(|m| {
            fs::symlink_metadata(cur.join(m)).is_ok_and(|meta| !meta.file_type().is_symlink())
        });
        if has_marker {
            roots.push(cur.clone());
            if let Ok(c) = fs::canonicalize(&cur)
                && !roots.contains(&c)
            {
                roots.push(c);
            }
        }
        if !cur.pop() {
            break;
        }
    }
    roots
}

fn is_system_temp_root(p: &Path) -> bool {
    let s = p.to_string_lossy();
    if matches!(
        s.as_ref(),
        "/" | "/tmp" | "/private" | "/private/tmp" | "/var" | "/var/folders" | "/private/var" | "/private/var/folders"
    ) {
        return true;
    }
    let sys_tmp = std::env::temp_dir();
    p == sys_tmp || fs::canonicalize(&sys_tmp).is_ok_and(|ct| p == ct)
}

fn common_path_ancestor(a: &Path, b: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for (ca, cb) in a.components().zip(b.components()) {
        if ca == cb {
            out.push(ca.as_os_str());
        } else {
            break;
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    let p_comps: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let pre_comps: Vec<String> = prefix
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    !pre_comps.is_empty() && p_comps.len() >= pre_comps.len() && p_comps[..pre_comps.len()] == pre_comps[..]
}

fn is_protected_home_output_path(canon_target: &Path) -> bool {
    let Some(home) = resolve_home_dir_opt() else {
        return false;
    };
    let mut home_roots = vec![home.clone()];
    if let Ok(ch) = fs::canonicalize(&home)
        && !home_roots.contains(&ch)
    {
        home_roots.push(ch);
    }
    for hr in &home_roots {
        if !path_starts_with_ci(canon_target, hr) {
            continue;
        }
        let hr_len = hr.components().count();
        let rest: Vec<String> = canon_target
            .components()
            .skip(hr_len)
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        let Some(first) = rest.first() else {
            return true;
        };
        if matches!(
            first.as_str(),
            ".cortex" | ".gemini" | ".pi" | ".ssh" | ".aws" | ".gnupg" | ".kube"
                | ".netrc" | ".npmrc" | ".docker" | ".env" | ".git-credentials" | ".pypirc"
        ) || (first.starts_with(".env.") && !cortex_core::is_env_template_filename(first))
            || (first == ".config"
                && rest.get(1).is_some_and(|s| matches!(s.as_str(), "opencode" | "gh" | "gcloud")))
            || (first == "library" && rest.get(1).is_some_and(|s| s == "keychains"))
        {
            return true;
        }
    }
    false
}

/// Validate a CLI output path against traversal (`..`), symlinked components, `$HOME` secrets,
/// and SSOT `cortex_core::governance_paths` relative to workspace / Git / cwd roots (`EXIT 78`).
pub fn validate_safe_cli_output_path(
    target: &Path,
    ws_opt: Option<&Path>,
) -> Result<PathBuf, (ExitCode, String)> {
    let tamper = |msg: String| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg);
    if target.as_os_str().is_empty()
        || target.to_string_lossy().contains('\0')
        || target.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: unsafe output path `{}`",
            target.display()
        )));
    }
    let cwd = std::env::current_dir().map_err(|e| {
        (
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("failed reading current_dir: {e}"),
        )
    })?;
    let abs_raw = if target.is_absolute() {
        target.to_path_buf()
    } else {
        cwd.join(target)
    };

    // Reject any symlinked ancestor or leaf component (excluding macOS `/tmp`, `/var`, `/private` OS mounts).
    let mut ancestors = Vec::new();
    let mut cur = Some(abs_raw.as_path());
    while let Some(p) = cur {
        if matches!(p.to_str(), Some("/" | "/tmp" | "/var" | "/private")) {
            break;
        }
        ancestors.push(p.to_path_buf());
        cur = p.parent();
    }
    ancestors.reverse();
    for anc in &ancestors {
        match fs::symlink_metadata(anc) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(tamper(format!(
                    "POLICY_TAMPER_DETECTED: failed lstat on `{}`: {e}",
                    anc.display()
                )));
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink component `{}`",
                    anc.display()
                )));
            }
            Ok(meta) if anc != &abs_raw && !meta.is_dir() => {
                return Err(tamper(format!(
                    "POLICY_TAMPER_DETECTED: non-directory ancestor `{}`",
                    anc.display()
                )));
            }
            Ok(_) => {}
        }
    }

    let canon_target = resolve_canonical_preserving_tail(&abs_raw).ok_or_else(|| {
        tamper(format!(
            "POLICY_TAMPER_DETECTED: failed canonicalizing output path `{}`",
            target.display()
        ))
    })?;

    if is_protected_home_output_path(&canon_target) {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing protected output path `{}`",
            target.display()
        )));
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_root = |p: PathBuf| {
        if !roots.contains(&p) {
            roots.push(p);
        }
    };
    if let Some(ws) = ws_opt {
        push_root(ws.to_path_buf());
        if let Ok(c) = fs::canonicalize(ws) {
            push_root(c.clone());
            for r in find_enclosing_project_roots(&c) {
                push_root(r);
            }
        }
        for r in find_enclosing_project_roots(ws) {
            push_root(r);
        }
    }
    push_root(cwd.clone());
    if let Ok(canon_cwd) = fs::canonicalize(&cwd) {
        push_root(canon_cwd.clone());
        for r in find_enclosing_project_roots(&canon_cwd) {
            push_root(r);
        }
        if let Some(anc) = common_path_ancestor(&canon_cwd, &canon_target)
            && !is_system_temp_root(&anc)
            && anc.components().count() >= 3
        {
            push_root(anc);
        }
    }
    for r in find_enclosing_project_roots(&canon_target) {
        push_root(r);
    }

    let mut effective_pol: Option<cortex_core::RepoPathPolicy> = None;
    let mut matched_rel_relaxed = false;
    for root in &roots {
        if let Ok(rel) = canon_target.strip_prefix(root) {
            let rel_s = rel.to_string_lossy();
            if rel_s.is_empty() {
                continue;
            }
            let pol = cortex_core::load_verified_repo_path_policy_fast(root).map_err(tamper)?;
            if cortex_core::is_ci_protected_tamper_path_with_policy(&rel_s, &pol)
                != cortex_core::CiPathClassification::Allowed
            {
                return Err(tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing protected workspace output path `{}`",
                    target.display()
                )));
            }
            let rel_segs: Vec<&str> = rel_s
                .split(['/', '\\'])
                .filter(|s| !s.is_empty() && *s != ".")
                .collect();
            if pol.is_relaxed_default_workflow(&rel_segs) {
                matched_rel_relaxed = true;
            }
            effective_pol = Some(match effective_pol {
                Some(prev) => prev.strictest_union(&pol),
                None => pol,
            });
        }
    }
    let eff_pol = effective_pol.unwrap_or_else(cortex_core::RepoPathPolicy::empty);

    let raw_str = target.to_string_lossy();
    let canon_str = canon_target.to_string_lossy();
    if cortex_core::is_ci_protected_tamper_path_with_policy(&raw_str, &eff_pol)
        != cortex_core::CiPathClassification::Allowed
        || cortex_core::is_ci_protected_tamper_path_with_policy(&canon_str, &eff_pol)
            != cortex_core::CiPathClassification::Allowed
    {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing protected output path `{}`",
            target.display()
        )));
    }

    let canon_comps: Vec<String> = canon_target
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    if !matched_rel_relaxed
        && canon_comps
            .windows(2)
            .any(|w| w[0] == ".github" && w[1] == "workflows")
    {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing `.github/workflows` output path `{}`",
            target.display()
        )));
    }

    Ok(canon_target)
}

pub fn check_not_shallow_repo(workspace: &Path) -> Result<(), CanonicalExitCode> {
    if workspace.join(".git").join("shallow").exists() {
        eprintln!(
            "{}: shallow repository detected (.git/shallow present); run `git fetch --unshallow`",
            CanonicalExitCode::ShallowRepoOrUsage.symbol()
        );
        return Err(CanonicalExitCode::ShallowRepoOrUsage);
    }
    Ok(())
}

/// Strictly read-only workspace namespace computation (`ws:<blake3>`).
///
/// Produces the exact same namespace digest as [`resolve_workspace_namespace`] for both Git and
/// non-Git workspaces without creating `.git/cortex/` or provisioning `.git/cortex/ws_cap.token`
/// (`M12`, `DOC-12`).
pub fn compute_workspace_namespace_readonly(workspace: &Path) -> String {
    if let Ok((_canon_root, token_path)) = resolve_cortex_git_token_path(workspace)
        && let Ok(bound) = resolve_logical_workspace_namespace(workspace, &token_path)
    {
        return bound;
    }
    let canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-ws-fallback-v3.3:");
    hasher.update(canon.to_string_lossy().as_bytes());
    let hex = hasher.finalize().to_hex();
    format!("ws:{}", &hex.as_str()[..32])
}

/// Resolve logical workspace namespace strictly from `<common_git_dir>/cortex/ws_cap.token`
/// (`ws:<blake3>`, matching `ipc::resolve_logical_workspace_namespace`), or canonical path digest
/// for non-git workspaces. Never derives `proj:<id>` from unsigned `_genesis/constitution.yaml`.
pub fn resolve_workspace_namespace(workspace: &Path, explicit_ns: Option<&str>) -> String {
    if let Some(ns) = explicit_ns.map(str::trim).filter(|s| !s.is_empty()) {
        return ns.to_string();
    }
    if let Ok((_canon_root, token_path)) = resolve_cortex_git_token_path(workspace) {
        let _ = ensure_ws_cap_token_at_path(&token_path);
        if let Ok(bound) = resolve_logical_workspace_namespace(workspace, &token_path) {
            return bound;
        }
    }
    compute_workspace_namespace_readonly(workspace)
}

pub fn resolve_cortex_db_path(explicit_db: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit_db {
        Some(p) => {
            validate_explicit_sqlite_path(&p, "database")?;
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                ensure_private_dir_for_db_parent(parent)
                    .map_err(|e| format!("failed preparing DB directory {}: {e}", parent.display()))?;
            }
            Ok(p)
        }
        None => {
            let home = try_resolve_cortex_home_dir()?;
            ensure_private_dir(&home)
                .map_err(|e| format!("failed creating {}: {e}", home.display()))?;
            let db = home.join("cortex.sqlite");
            validate_explicit_sqlite_path(&db, "database")?;
            Ok(db)
        }
    }
}

/// Pure-SQLite CLI database handle with zero neural embedder or `CortexEngine` initialization.
///
/// Enforces explicit-path validation, `-wal`/`-shm` symlink rejection, and the daemon-active
/// schema-migration guard without ever touching `snapshot.bin` or `cortex_meta.model_id`.
pub struct LocalCliSqliteHandle {
    pub pool: cortex_core::db::SqlitePool,
    pub db_path: PathBuf,
    pub is_default_db: bool,
}

impl LocalCliSqliteHandle {
    /// Checkpoint the SQLite WAL passively, close the pool, and notify any live `cortex serve`
    /// daemon to replay external WAL updates when targeting the canonical default database.
    pub fn checkpoint_and_notify_daemon(self, ws: &Path) {
        if let Ok(conn) = self.pool.acquire() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        }
        let notify = self.is_default_db;
        drop(self.pool);
        if notify {
            crate::commands::adr_cmd::notify_running_daemon_wal_sync(ws);
        }
    }
}

/// Read the active `cortex_meta.model_id` recorded in SQLite without loading any embedder runtime.
pub(crate) fn read_sqlite_meta_model_id(conn: &rusqlite::Connection) -> String {
    cortex_core::db::read_cortex_meta(conn)
        .ok()
        .map(|m| m.model_id)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| crate::runtime_init::active_quant_profile_id().to_string())
}

/// Open `cortex.sqlite` strictly through [`cortex_core::db::SqlitePool::open_cortex`] with zero
/// ML model loading and zero `CortexEngine` / `RcuIndex` construction.
pub fn open_local_cli_sqlite_only(
    explicit_db: Option<PathBuf>,
) -> Result<LocalCliSqliteHandle, String> {
    let db_path = resolve_cortex_db_path(explicit_db)?;
    super::common_io::check_sqlite_sidecars_not_symlinks(&db_path)?;
    guard_default_db_migration_while_daemon_active(&db_path)?;
    let is_default_db = is_canonical_default_cortex_db(&db_path);
    let pool = cortex_core::db::SqlitePool::open_cortex(&db_path, 1)
        .map_err(|e| format!("failed opening local cortex.sqlite `{}`: {e}", db_path.display()))?;
    Ok(LocalCliSqliteHandle {
        pool,
        db_path,
        is_default_db,
    })
}

/// Open `cortex_code.sqlite` directly via [`cortex_core::db::SqlitePool::open_code`] without
/// opening `cortex.sqlite` or initializing any embedding runtime.
pub fn open_local_cli_code_db_only(
    explicit_cortex_home: Option<&Path>,
    explicit_db_for_parent: Option<&Path>,
    explicit_code_db: Option<PathBuf>,
) -> Result<cortex_core::db::SqlitePool, String> {
    if let Some(h) = explicit_cortex_home {
        ensure_private_dir(h)
            .map_err(|e| format!("failed creating {}: {e}", h.display()))?;
    }
    let code_db_path = match explicit_code_db {
        Some(cp) => {
            validate_explicit_sqlite_path(&cp, "code database")?;
            if let Some(parent) = cp.parent()
                && !parent.as_os_str().is_empty()
            {
                ensure_private_dir_for_db_parent(parent).map_err(|e| {
                    format!("failed preparing code DB directory {}: {e}", parent.display())
                })?;
            }
            cp
        }
        None => match (explicit_db_for_parent, explicit_cortex_home) {
            (Some(db), _) => {
                validate_explicit_sqlite_path(db, "database")?;
                if let Some(parent) = db.parent().filter(|p| !p.as_os_str().is_empty()) {
                    ensure_private_dir_for_db_parent(parent).map_err(|e| {
                        format!("failed preparing code DB directory {}: {e}", parent.display())
                    })?;
                    parent.join("cortex_code.sqlite")
                } else {
                    PathBuf::from("cortex_code.sqlite")
                }
            }
            (None, Some(h)) => h.join("cortex_code.sqlite"),
            (None, None) => {
                let home = try_resolve_cortex_home_dir()?;
                ensure_private_dir(&home)
                    .map_err(|e| format!("failed creating {}: {e}", home.display()))?;
                home.join("cortex_code.sqlite")
            }
        },
    };
    validate_explicit_sqlite_path(&code_db_path, "code database")?;
    super::common_io::check_sqlite_sidecars_not_symlinks(&code_db_path)?;
    cortex_core::db::SqlitePool::open_code(&code_db_path, 1).map_err(|e| {
        format!(
            "failed opening local cortex_code.sqlite `{}`: {e}",
            code_db_path.display()
        )
    })
}

pub fn open_local_cli_engine(explicit_db: Option<PathBuf>) -> Result<CortexEngine, String> {
    open_local_cli_engine_with_code_db(explicit_db, None)
}

/// Fail-closed DB-thrash guard (`ADR-0006:74`): refuse opening the default `$CORTEX_HOME/cortex.sqlite`
/// with an explicitly overridden `CORTEX_EMBEDDER` whose `model_id` differs from the active DB's
/// `cortex_meta.model_id` while `daemon.sock` is actively listening.
pub fn check_local_cli_embedder_db_thrash(
    is_default_db: bool,
    env_override_present: bool,
    daemon_listening: bool,
    db_meta_model_id: Option<&str>,
    resolved_model_id: &str,
    socket_path: &Path,
) -> Result<(), String> {
    if is_default_db
        && env_override_present
        && daemon_listening
        && let Some(active_db_model) = db_meta_model_id
        && !active_db_model.is_empty()
        && active_db_model != resolved_model_id
    {
        return Err(format!(
            "DB_THRASH_GUARD: refusing to open default cortex.sqlite with `{resolved_model_id}` via CORTEX_EMBEDDER while live `cortex serve` daemon on `{}` uses `{active_db_model}` (would rebuild snapshot.bin while daemon is active). Stop the daemon first (`cortex service stop`), or pass `--db <isolated_path>`.",
            socket_path.display()
        ));
    }
    Ok(())
}

/// Return `true` when `db_path` canonically targets `<default_cortex_home>/cortex.sqlite`
/// (including bare/multi-segment relative paths, symlinked parents, hardlinks, and APFS case variants).
pub(crate) fn is_canonical_default_cortex_db_with(
    db_path: &Path,
    default_cortex_home: Option<&Path>,
) -> bool {
    if db_path.as_os_str().is_empty() {
        return false;
    }
    let Some(def) = default_cortex_home.filter(|p| !p.as_os_str().is_empty()) else {
        return false;
    };
    let default_db = def.join("cortex.sqlite");
    if canonical_db_target(db_path) == canonical_db_target(&default_db) {
        return true;
    }
    #[cfg(unix)]
    if let (Ok(m_db), Ok(m_def)) = (fs::metadata(db_path), fs::symlink_metadata(&default_db))
        && !m_def.file_type().is_symlink()
        && m_db.dev() == m_def.dev()
        && m_db.ino() == m_def.ino()
    {
        return true;
    }
    false
}

/// Return `true` when `db_path` canonically targets the resolved default `$CORTEX_HOME/cortex.sqlite`.
pub(crate) fn is_canonical_default_cortex_db(db_path: &Path) -> bool {
    let default_home = try_resolve_cortex_home_dir().ok();
    is_canonical_default_cortex_db_with(db_path, default_home.as_deref())
}

/// Fail-closed daemon-active schema migration guard (`ADR-20261222-BD73E9` §2):
/// refuses opening default `$CORTEX_HOME/cortex.sqlite` for schema upgrade while `daemon.sock`
/// is listening, including explicit `--db <default>` and symlinked/unverifiable DB targets.
pub(crate) fn guard_default_db_migration_while_daemon_active(db_path: &Path) -> Result<(), String> {
    let Ok(default_home) = try_resolve_cortex_home_dir() else {
        return Ok(());
    };
    if !is_canonical_default_cortex_db_with(db_path, Some(&default_home))
        || fs::symlink_metadata(db_path).is_err()
    {
        return Ok(());
    }
    let sock = crate::ipc::resolve_default_socket_path();
    let listening = crate::commands::service_lifecycle::is_socket_listening(&sock);
    guard_default_db_migration_while_daemon_active_with(db_path, &default_home, &sock, listening)
}

fn canonical_db_target(path: &Path) -> PathBuf {
    let anchored = if !path.as_os_str().is_empty() && path.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    if let Some(name) = anchored.file_name() {
        let parent = anchored
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    resolve_canonical_preserving_tail(&anchored).unwrap_or(anchored)
}

pub(crate) fn guard_default_db_migration_while_daemon_active_with(
    db_path: &Path,
    default_cortex_home: &Path,
    socket_path: &Path,
    daemon_listening: bool,
) -> Result<(), String> {
    if !daemon_listening
        || !is_canonical_default_cortex_db_with(db_path, Some(default_cortex_home))
        || fs::symlink_metadata(db_path).is_err()
    {
        return Ok(());
    }
    let hint = format!(
        "while live `cortex serve` daemon is active on `{}`. Run `cortex upgrade --restart-service` (or `cortex service stop` first).",
        socket_path.display()
    );
    match cortex_core::adr_health::open_sqlite_readonly_wal_safe(db_path, current_euid(), false) {
        cortex_core::adr_health::OpenRoOutcome::Tamper(msg) => {
            Err(format!("POLICY_TAMPER_DETECTED: {msg}"))
        }
        cortex_core::adr_health::OpenRoOutcome::Absent => Ok(()),
        cortex_core::adr_health::OpenRoOutcome::Opened(conn) => {
            match conn.query_row("PRAGMA user_version;", [], |r| r.get::<_, i64>(0)) {
                Ok(uv) if uv >= i64::from(cortex_core::CORTEX_SCHEMA_USER_VERSION) => Ok(()),
                Ok(uv) => Err(format!(
                    "MIGRATION_DAEMON_ACTIVE: default cortex.sqlite is at schema user_version={uv} (target {}) {hint}",
                    cortex_core::CORTEX_SCHEMA_USER_VERSION
                )),
                Err(e) => Err(format!(
                    "MIGRATION_DAEMON_ACTIVE: failed probing PRAGMA user_version ({e}) {hint}"
                )),
            }
        }
        cortex_core::adr_health::OpenRoOutcome::Unreadable(msg)
        | cortex_core::adr_health::OpenRoOutcome::SandboxRestricted(msg) => Err(format!(
            "MIGRATION_DAEMON_ACTIVE: cannot verify default cortex.sqlite schema version ({msg}) {hint}"
        )),
    }
}

pub fn open_local_cli_engine_with_code_db(
    explicit_db: Option<PathBuf>,
    explicit_code_db: Option<PathBuf>,
) -> Result<CortexEngine, String> {
    open_local_cli_engine_in_cortex_home(None, explicit_db, explicit_code_db)
}

pub fn open_local_cli_engine_in_cortex_home(
    explicit_cortex_home: Option<&Path>,
    explicit_db: Option<PathBuf>,
    explicit_code_db: Option<PathBuf>,
) -> Result<CortexEngine, String> {
    let default_cortex_home = try_resolve_cortex_home_dir();
    if let Some(h) = explicit_cortex_home {
        ensure_private_dir(h)
            .map_err(|e| format!("failed creating {}: {e}", h.display()))?;
    }
    let has_explicit_db = explicit_db.is_some();
    let db_path = match (explicit_db, explicit_cortex_home) {
        (Some(p), _) => resolve_cortex_db_path(Some(p))?,
        (None, Some(h)) => {
            let db = h.join("cortex.sqlite");
            validate_explicit_sqlite_path(&db, "database")?;
            db
        }
        (None, None) => resolve_cortex_db_path(None)?,
    };
    let explicit_parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);
    let effective_cortex_home = match explicit_cortex_home {
        Some(h) => h.to_path_buf(),
        None => match &default_cortex_home {
            Ok(def) => def.clone(),
            Err(_) if has_explicit_db => uid_scoped_fallback_cortex_home(),
            Err(e) => return Err(e.clone()),
        },
    };
    let parent_dir = explicit_parent.unwrap_or_else(|| {
        if has_explicit_db {
            PathBuf::from(".")
        } else {
            effective_cortex_home.clone()
        }
    });
    let is_default_db =
        is_canonical_default_cortex_db_with(&db_path, default_cortex_home.as_deref().ok());
    let code_db_path = match explicit_code_db {
        Some(cp) => {
            validate_explicit_sqlite_path(&cp, "code database")?;
            if let Some(parent) = cp.parent()
                && !parent.as_os_str().is_empty()
            {
                ensure_private_dir_for_db_parent(parent).map_err(|e| {
                    format!("failed preparing code DB directory {}: {e}", parent.display())
                })?;
            }
            cp
        }
        None => parent_dir.join("cortex_code.sqlite"),
    };
    let snap_path = parent_dir.join("snapshot.bin");
    let snap_key_path = parent_dir.join("snapshot.key");

    guard_default_db_migration_while_daemon_active(&db_path)?;

    let env_override_present = std::env::var(crate::neural_embed::CORTEX_EMBEDDER_ENV)
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let mode = crate::neural_embed::resolve_embedder_selection_mode(None)?;
    let mut emb_opts = crate::neural_embed::EmbedderResolveOptions::for_cortex_home(
        effective_cortex_home,
        mode,
    );
    emb_opts.db_parent_dir = Some(parent_dir);
    let embedder = crate::neural_embed::resolve_workspace_embedder(&emb_opts)?;

    if is_default_db && env_override_present {
        let socket_path = crate::ipc::resolve_default_socket_path();
        if crate::commands::service_lifecycle::is_socket_listening(&socket_path) {
            let db_meta_model_id = match cortex_core::adr_health::open_sqlite_readonly_wal_safe(
                &db_path,
                current_euid(),
                false,
            ) {
                cortex_core::adr_health::OpenRoOutcome::Tamper(msg) => {
                    return Err(format!("POLICY_TAMPER_DETECTED: {msg}"));
                }
                cortex_core::adr_health::OpenRoOutcome::Absent => None,
                cortex_core::adr_health::OpenRoOutcome::Opened(c) => {
                    let meta = cortex_core::db::read_cortex_meta(&c).map_err(|e| {
                        format!(
                            "DB_THRASH_GUARD: failed reading active default cortex.sqlite metadata ({e}) while live daemon is active on `{}`",
                            socket_path.display()
                        )
                    })?;
                    Some(meta.model_id)
                }
                cortex_core::adr_health::OpenRoOutcome::Unreadable(msg)
                | cortex_core::adr_health::OpenRoOutcome::SandboxRestricted(msg) => {
                    return Err(format!(
                        "DB_THRASH_GUARD: cannot verify active default cortex.sqlite model_id ({msg}) while live daemon is active on `{}`",
                        socket_path.display()
                    ));
                }
            };
            check_local_cli_embedder_db_thrash(
                true,
                true,
                true,
                db_meta_model_id.as_deref(),
                embedder.model_id(),
                &socket_path,
            )?;
        }
    }

    CortexEngine::open_with_embedder(
        &db_path,
        Some(&code_db_path),
        Some(&snap_path),
        Some(&snap_key_path),
        4,
        embedder,
    )
    .map_err(|e| format!("failed opening CortexEngine at {}: {e}", db_path.display()))
}

#[cfg(test)]
mod tests {
    use super::resolve_workspace_namespace;
    use crate::ipc::resolve_logical_workspace_namespace;
    use cortex_core::ipc_auth::resolve_cortex_git_token_path;
    use cortex_core::Constitution;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn resolve_workspace_namespace_ignores_unsigned_constitution_project_id() {
        let base = std::env::temp_dir().join(format!("cx-common-ns-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws_a = base.join("ws-a");
        let ws_b = base.join("ws-b");
        for ws in [&ws_a, &ws_b] {
            fs::create_dir_all(ws.join(".git")).unwrap();
            fs::create_dir_all(ws.join("_genesis")).unwrap();
            fs::write(
                ws.join("_genesis/constitution.yaml"),
                "version: \"3.3\"\nproject_id: \"payments-core\"\nidentity:\n  profile: \"Test\"\n  primary_language: \"en\"\n  preserve_english_terms: true\n",
            )
            .unwrap();
        }

        let ns_a = resolve_workspace_namespace(&ws_a, None);
        let ns_b = resolve_workspace_namespace(&ws_b, None);
        assert!(ns_a.starts_with("ws:"), "expected ws: prefix, got {ns_a}");
        assert!(ns_b.starts_with("ws:"), "expected ws: prefix, got {ns_b}");
        assert_ne!(
            ns_a, ns_b,
            "separate repos sharing unsigned project_id must never collide"
        );
        assert_ne!(ns_a, "proj:payments-core");
        assert_ne!(ns_b, "proj:payments-core");

        // Must match ipc::resolve_logical_workspace_namespace identically (no daemon split-brain).
        let (_, tok_a) = resolve_cortex_git_token_path(&ws_a).unwrap();
        let (_, tok_b) = resolve_cortex_git_token_path(&ws_b).unwrap();
        assert_eq!(ns_a, resolve_logical_workspace_namespace(&ws_a, &tok_a).unwrap());
        assert_eq!(ns_b, resolve_logical_workspace_namespace(&ws_b, &tok_b).unwrap());

        // Also reject `proj:` and forged `ws:` values in unsigned project_id while preserving display metadata.
        for forged in ["proj:payments-core", "ws:00000000000000000000000000000000"] {
            fs::write(
                ws_b.join("_genesis/constitution.yaml"),
                format!(
                    "version: \"3.3\"\nproject_id: \"{forged}\"\nidentity:\n  profile: \"Test\"\n  primary_language: \"en\"\n  preserve_english_terms: true\n"
                ),
            )
            .unwrap();
            assert_eq!(
                resolve_workspace_namespace(&ws_b, None),
                ns_b,
                "unsigned project_id '{forged}' must never alter workspace namespace"
            );
            let (doc, true) = Constitution::load_from_workspace(&ws_b).unwrap() else {
                panic!("expected constitution on disk");
            };
            assert_eq!(doc.project_id.as_deref(), Some(forged));
        }

        // Non-git fallback path must still produce ws:<digest>, never proj:.
        let non_git = base.join("non-git");
        fs::create_dir_all(non_git.join("_genesis")).unwrap();
        fs::write(
            non_git.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\nproject_id: \"payments-core\"\nidentity:\n  profile: \"Test\"\n  primary_language: \"en\"\n  preserve_english_terms: true\n",
        )
        .unwrap();
        let ns_nongit = resolve_workspace_namespace(&PathBuf::from(&non_git), None);
        assert!(ns_nongit.starts_with("ws:"));
        assert_ne!(ns_nongit, "proj:payments-core");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn open_local_cli_engine_in_cortex_home_isolates_dbs_inside_explicit_home() {
        let base = std::env::temp_dir().join(format!("cx-common-iso-home-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let iso_home = base.join("isolated-cortex-home");

        let engine = super::open_local_cli_engine_in_cortex_home(Some(&iso_home), None, None)
            .expect("open isolated CLI engine in explicit cortex_home");
        drop(engine);

        assert!(iso_home.join("cortex.sqlite").is_file());
        assert!(iso_home.join("cortex_code.sqlite").is_file());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df31441_try_resolve_cortex_home_dir_and_uid_scoped_fallback() {
        use std::ffi::OsStr;

        // Explicit CORTEX_HOME takes precedence over HOME.
        assert_eq!(
            super::try_resolve_cortex_home_dir_with_env(
                Some(OsStr::new("/custom/cortex-home")),
                Some(OsStr::new("/home/alice")),
            )
            .expect("explicit CORTEX_HOME"),
            PathBuf::from("/custom/cortex-home")
        );

        // Empty or missing CORTEX_HOME falls back to $HOME/.cortex.
        assert_eq!(
            super::try_resolve_cortex_home_dir_with_env(
                Some(OsStr::new("")),
                Some(OsStr::new("/home/alice")),
            )
            .expect("empty CORTEX_HOME -> HOME/.cortex"),
            PathBuf::from("/home/alice/.cortex")
        );
        assert_eq!(
            super::try_resolve_cortex_home_dir_with_env(None, Some(OsStr::new("/home/alice")))
                .expect("HOME/.cortex"),
            PathBuf::from("/home/alice/.cortex")
        );

        // Both unset or empty -> fail closed (ADR-0002 TM-29).
        let err_none = super::try_resolve_cortex_home_dir_with_env(None, None)
            .expect_err("must fail closed when both CORTEX_HOME and HOME are unset");
        assert!(err_none.contains("ADR-0002 TM-29"), "unexpected err: {err_none}");
        let err_empty = super::try_resolve_cortex_home_dir_with_env(
            Some(OsStr::new("")),
            Some(OsStr::new("")),
        )
        .expect_err("must fail closed when both CORTEX_HOME and HOME are empty");
        assert!(err_empty.contains("ADR-0002 TM-29"), "unexpected err: {err_empty}");

        // UID-scoped infallible fallback lives under temp_dir with current EUID suffix.
        let fallback = super::uid_scoped_fallback_cortex_home();
        assert!(fallback.starts_with(std::env::temp_dir()));
        #[cfg(unix)]
        assert!(
            fallback.ends_with(format!("cortex-home-uid-{}", crate::ipc::current_euid())),
            "expected UID-scoped fallback, got {}",
            fallback.display()
        );
        assert_ne!(fallback.file_name().and_then(|s| s.to_str()), Some(".cortex"));
    }

    #[test]
    fn guard_default_db_migration_while_daemon_active_enforces_fail_closed_matrix() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!(
            "cx-common-mig-guard-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let default_home = base.join("default-home");
        let isolated_dir = base.join("isolated");
        fs::create_dir_all(&default_home).unwrap();
        fs::create_dir_all(&isolated_dir).unwrap();
        let default_db = default_home.join("cortex.sqlite");
        let fake_sock = default_home.join("daemon.sock");

        // 1. v5 default DB while daemon listening -> MIGRATION_DAEMON_ACTIVE!
        {
            let conn = rusqlite::Connection::open(&default_db).unwrap();
            conn.execute_batch("PRAGMA user_version = 5;").unwrap();
        }
        let err_v5 = super::guard_default_db_migration_while_daemon_active_with(
            &default_db,
            &default_home,
            &fake_sock,
            true,
        )
        .expect_err("v5 default DB must be blocked while daemon active");
        assert!(err_v5.contains("MIGRATION_DAEMON_ACTIVE"), "{err_v5}");

        // Same v5 default DB when daemon is NOT listening -> allowed!
        super::guard_default_db_migration_while_daemon_active_with(
            &default_db,
            &default_home,
            &fake_sock,
            false,
        )
        .expect("daemon stopped allows migration");

        // Isolated v5 DB while daemon IS listening -> allowed!
        let iso_db = isolated_dir.join("cortex.sqlite");
        {
            let conn = rusqlite::Connection::open(&iso_db).unwrap();
            conn.execute_batch("PRAGMA user_version = 5;").unwrap();
        }
        super::guard_default_db_migration_while_daemon_active_with(
            &iso_db,
            &default_home,
            &fake_sock,
            true,
        )
        .expect("isolated DB must not be blocked");

        // 2. Default DB already at v6 while daemon listening -> allowed!
        {
            let conn = rusqlite::Connection::open(&default_db).unwrap();
            conn.execute_batch("PRAGMA user_version = 6;").unwrap();
        }
        super::guard_default_db_migration_while_daemon_active_with(
            &default_db,
            &default_home,
            &fake_sock,
            true,
        )
        .expect("v6 default DB allowed while daemon active");

        // 3. WAL-mode default DB with `-wal` but absent `-shm` -> fails closed MIGRATION_DAEMON_ACTIVE!
        {
            let conn = rusqlite::Connection::open(&default_db).unwrap();
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA user_version = 5; CREATE TABLE t(x); INSERT INTO t VALUES (1);")
                .unwrap();
        }
        fs::write(default_home.join("cortex.sqlite-wal"), b"synthetic-wal").unwrap();
        let _ = fs::remove_file(default_home.join("cortex.sqlite-shm"));
        let err_wal = super::guard_default_db_migration_while_daemon_active_with(
            &default_db,
            &default_home,
            &fake_sock,
            true,
        )
        .expect_err("WAL without SHM must fail closed");
        assert!(err_wal.contains("MIGRATION_DAEMON_ACTIVE"), "{err_wal}");

        // 4. Symlinked AND dangling-symlink default DB -> POLICY_TAMPER_DETECTED!
        let _ = fs::remove_file(&default_db);
        let _ = fs::remove_file(default_home.join("cortex.sqlite-wal"));
        symlink(&iso_db, &default_db).unwrap();
        let err_sym = super::guard_default_db_migration_while_daemon_active_with(
            &default_db,
            &default_home,
            &fake_sock,
            true,
        )
        .expect_err("symlink default DB must fail tamper");
        assert!(err_sym.contains("POLICY_TAMPER_DETECTED"), "{err_sym}");

        let _ = fs::remove_file(&default_db);
        symlink(base.join("does-not-exist.sqlite"), &default_db).unwrap();
        let err_dangling = super::guard_default_db_migration_while_daemon_active_with(
            &default_db,
            &default_home,
            &fake_sock,
            true,
        )
        .expect_err("dangling symlink default DB must fail tamper");
        assert!(err_dangling.contains("POLICY_TAMPER_DETECTED"), "{err_dangling}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn canonical_default_db_matches_bare_relative_and_symlinked_parents() {
        use std::os::unix::fs::symlink;
        let cwd = std::env::current_dir().expect("cwd");
        // Bare relative `cortex.sqlite` resolves against cwd even when absent.
        assert!(super::is_canonical_default_cortex_db_with(
            std::path::Path::new("cortex.sqlite"),
            Some(&cwd)
        ));
        assert!(!super::is_canonical_default_cortex_db_with(
            std::path::Path::new("other.sqlite"),
            Some(&cwd)
        ));
        assert!(!super::is_canonical_default_cortex_db_with(
            std::path::Path::new("cortex.sqlite"),
            None
        ));
        assert!(!super::is_canonical_default_cortex_db_with(
            std::path::Path::new(""),
            Some(&cwd)
        ));
        assert!(!super::is_canonical_default_cortex_db_with(
            std::path::Path::new("cortex.sqlite"),
            Some(std::path::Path::new(""))
        ));
        // Multi-segment relative path with nonexistent parent anchors against cwd.
        assert!(super::is_canonical_default_cortex_db_with(
            std::path::Path::new("cx-nonexistent-rel-home/cortex.sqlite"),
            Some(&cwd.join("cx-nonexistent-rel-home"))
        ));

        let base = std::env::temp_dir().join(format!("cx-common-canon-db-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_home = base.join("real-home");
        let link_home = base.join("link-home");
        fs::create_dir_all(&real_home).unwrap();
        symlink(&real_home, &link_home).unwrap();
        assert!(super::is_canonical_default_cortex_db_with(
            &link_home.join("cortex.sqlite"),
            Some(&real_home)
        ));
        assert!(!super::is_canonical_default_cortex_db_with(
            &base.join("isolated/cortex.sqlite"),
            Some(&real_home)
        ));

        // Hardlink and leaf-symlink targeting default_db match via (dev, ino), while
        // `resolve_cortex_db_path` rejects degenerate and symlinked explicit DB paths.
        let real_db = real_home.join("cortex.sqlite");
        fs::write(&real_db, b"").unwrap();
        let hardlink_db = base.join("hardlink-alias.sqlite");
        fs::hard_link(&real_db, &hardlink_db).unwrap();
        assert!(super::is_canonical_default_cortex_db_with(
            &hardlink_db,
            Some(&real_home)
        ));
        let leaf_sym_db = base.join("leaf-sym-alias.sqlite");
        symlink(&real_db, &leaf_sym_db).unwrap();
        assert!(super::is_canonical_default_cortex_db_with(
            &leaf_sym_db,
            Some(&real_home)
        ));
        let err_sym = super::resolve_cortex_db_path(Some(leaf_sym_db))
            .expect_err("leaf symlink DB must fail closed");
        assert!(err_sym.contains("POLICY_TAMPER_DETECTED"), "{err_sym}");
        for bad in ["", ":memory:", "/", ".", ".."] {
            assert!(
                super::resolve_cortex_db_path(Some(PathBuf::from(bad))).is_err(),
                "expected resolve_cortex_db_path to reject `{bad}`"
            );
        }
        assert!(
            super::resolve_cortex_db_path(Some(real_home.clone())).is_err(),
            "directory path must be rejected"
        );
        let _ = fs::remove_dir_all(&base);
    }
}
