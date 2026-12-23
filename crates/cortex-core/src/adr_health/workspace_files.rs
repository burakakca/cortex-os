//! Workspace discovery, concurrent-stdout-draining bounded Git runner, regular-blob tracked
//! file inventory, and secret/path safety helpers.

#![forbid(unsafe_code)]

use super::AdrHealthError;
pub(crate) use super::adr_scan::{
    AdrReadFailure, RawAdrFile, scan_docs_adr_files_nofollow,
    scan_external_decisions_uids_nofollow,
};
pub(crate) use super::sqlite_ro::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
use crate::exocortex::{Constitution, ConstitutionAxiom};
use crate::grants::{GrantTier, OperationKind, classify_raw_rel_segments_for_op};
use crate::maintainers::MaintainersRegistry;
use crate::path_policy_glob::RepoPathPolicy;
use crate::policy_ratchet::{PolicyLockfile, verify_policy_lock_nofollow};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const GIT_LS_FILES_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_GIT_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
const MAX_FALLBACK_WALK_DEPTH: usize = 12;
const MAX_FALLBACK_WALK_FILES: usize = 50_000;

/// Return `true` iff `err` is strictly an OS sandbox denial (`libc::EPERM`, `os error 1`)
/// rather than a symlink (`ELOOP`) or POSIX mode (`EACCES`) violation.
pub fn is_os_sandbox_eperm_io(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EPERM)
}

/// Return `true` iff a lower-layer filesystem error message reflects OS sandbox `EPERM`
/// (`Operation not permitted` / `os error 1)`) without any symlink, mode, UID, or MAC tamper token.
pub fn is_os_sandbox_eperm_msg(msg: &str) -> bool {
    let has_eperm = msg.contains("Operation not permitted") || msg.contains("os error 1)");
    let has_tamper = msg.contains("symlink")
        || msg.contains("ELOOP")
        || msg.contains("MAC")
        || msg.contains("rollback")
        || msg.contains("UID")
        || msg.contains("mode=");
    has_eperm && !has_tamper
}

/// Return `true` when `rel_path` targets any `.git` segment (at any depth) or a non-normal
/// read-restricted secret path under `grants::tiers`.
pub(crate) fn path_is_secret_or_git(rel_path: &str) -> bool {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return true;
    }
    let norm = trimmed.replace('\\', "/");
    let has_git_seg = norm.split('/').any(|seg| seg.eq_ignore_ascii_case(".git"));
    if has_git_seg {
        return true;
    }
    classify_raw_rel_segments_for_op(&norm, &[], &RepoPathPolicy::empty(), OperationKind::Read)
        != GrantTier::NormalWorkspace
}

pub(crate) struct WorkspaceContext {
    pub(crate) canon_ws_root: PathBuf,
    pub(crate) has_git: bool,
    pub(crate) shallow_repo: bool,
    pub(crate) docs_adr_present: bool,
    pub(crate) adr_files: Vec<RawAdrFile>,
    pub(crate) external_decision_uids: HashSet<String>,
    pub(crate) external_decision_files: Vec<RawAdrFile>,
    pub(crate) rule_ids: HashSet<String>,
    pub(crate) constitution_axiom_ids: HashSet<String>,
    pub(crate) constitution_axioms: Vec<ConstitutionAxiom>,
    pub(crate) tracked_files: Vec<String>,
    pub(crate) tracked_set: HashSet<String>,
    pub(crate) tracked_top_dirs: HashSet<String>,
    pub(crate) tracked_dirs: HashSet<String>,
    pub(crate) tracked_file_stems_lower: HashSet<String>,
    pub(crate) policy_lock: Option<PolicyLockfile>,
    pub(crate) maintainers: Option<MaintainersRegistry>,
    pub(crate) governance_sandbox_restricted: bool,
}

#[derive(Debug)]
pub(crate) enum GitCaptureOutcome {
    Ok(Vec<u8>),
    NonZero,
    Unavailable,
    TimedOut,
    Truncated,
}

/// Execute `git` with a concurrent stdout reader thread and hard byte/wall-clock ceilings,
/// eliminating pipe-buffer deadlocks on large repositories.
pub(crate) fn run_git_bounded_capture(
    ws: &Path,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> GitCaptureOutcome {
    let mut cmd = Command::new("git");
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(ws)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return GitCaptureOutcome::Unavailable,
    };

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return GitCaptureOutcome::Unavailable;
    };

    let cap = max_bytes.saturating_add(1) as u64;
    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stdout.take(cap).read_to_end(&mut buf);
        (res, buf)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let Some(exit_status) = status else {
        let _ = reader_handle.join();
        return GitCaptureOutcome::TimedOut;
    };

    let Ok((read_res, bytes)) = reader_handle.join() else {
        return GitCaptureOutcome::Unavailable;
    };
    if read_res.is_err() {
        return GitCaptureOutcome::Unavailable;
    }
    if bytes.len() > max_bytes {
        return GitCaptureOutcome::Truncated;
    }
    if !exit_status.success() {
        return GitCaptureOutcome::NonZero;
    }
    GitCaptureOutcome::Ok(bytes)
}

fn collect_tracked_files_git(canon_ws_root: &Path, expected_euid: u32) -> Option<Vec<String>> {
    let GitCaptureOutcome::Ok(bytes) = run_git_bounded_capture(
        canon_ws_root,
        &["-c", "core.quotePath=false", "ls-files", "-s", "-z"],
        GIT_LS_FILES_TIMEOUT,
        MAX_GIT_CAPTURE_BYTES,
    ) else {
        return None;
    };
    let mut deleted: HashSet<String> = HashSet::new();
    if let GitCaptureOutcome::Ok(del_bytes) = run_git_bounded_capture(
        canon_ws_root,
        &["-c", "core.quotePath=false", "ls-files", "--deleted", "-z"],
        GIT_LS_FILES_TIMEOUT,
        MAX_GIT_CAPTURE_BYTES,
    ) {
        for rec in del_bytes.split(|&b| b == 0) {
            if let Ok(raw) = std::str::from_utf8(rec) {
                let norm = raw
                    .trim()
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .trim_start_matches('/')
                    .to_string();
                if !norm.is_empty() {
                    deleted.insert(norm);
                }
            }
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for rec in bytes.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta_bytes = &rec[..tab_pos];
        let path_bytes = &rec[tab_pos + 1..];
        let Some(mode) = meta_bytes.split(|&b| b == b' ').next() else {
            continue;
        };
        // Keep strictly regular file blobs (skip 120000 symlinks and 160000 gitlinks).
        if mode != b"100644" && mode != b"100755" {
            continue;
        }
        let Ok(raw_path) = std::str::from_utf8(path_bytes) else {
            continue;
        };
        let norm = raw_path
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        if !norm.is_empty()
            && !deleted.contains(&norm)
            && !path_is_secret_or_git(&norm)
            && seen.insert(norm.clone())
        {
            out.push(norm);
        }
    }

    // Union untracked non-ignored regular workspace files so newly added files match before `git add`.
    if let GitCaptureOutcome::Ok(other_bytes) = run_git_bounded_capture(
        canon_ws_root,
        &[
            "-c",
            "core.quotePath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
        ],
        GIT_LS_FILES_TIMEOUT,
        MAX_GIT_CAPTURE_BYTES,
    ) {
        for rec in other_bytes.split(|&b| b == 0) {
            if out.len() >= MAX_FALLBACK_WALK_FILES {
                break;
            }
            let Ok(raw_path) = std::str::from_utf8(rec) else {
                continue;
            };
            let norm = raw_path
                .trim()
                .replace('\\', "/")
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_string();
            if !norm.is_empty()
                && !path_is_secret_or_git(&norm)
                && !seen.contains(&norm)
                && regular_file_exists_under_ws_nofollow(canon_ws_root, &norm, expected_euid)
            {
                seen.insert(norm.clone());
                out.push(norm);
            }
        }
    }

    Some(out)
}

fn collect_workspace_files_walk_fallback(canon_ws_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(canon_ws_root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if out.len() >= MAX_FALLBACK_WALK_FILES {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if out.len() >= MAX_FALLBACK_WALK_FILES {
                break;
            }
            let path = ent.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = ent.file_name();
            if name.to_string_lossy().eq_ignore_ascii_case(".git") {
                continue;
            }
            if meta.is_dir() {
                if depth < MAX_FALLBACK_WALK_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if meta.file_type().is_file()
                && let Ok(rel) = path.strip_prefix(canon_ws_root)
            {
                let norm = rel.to_string_lossy().replace('\\', "/");
                if !norm.is_empty() && !path_is_secret_or_git(&norm) {
                    out.push(norm);
                }
            }
        }
    }
    out.sort();
    out
}

/// Inspect workspace structure, tracked regular files, `docs/adr/`, external decision UIDs,
/// constitution axioms, and governance lockfiles strictly read-only via `O_NOFOLLOW`.
pub(crate) fn collect_workspace_context(
    ws: &Path,
    expected_euid: u32,
    strictly_local: bool,
) -> Result<WorkspaceContext, AdrHealthError> {
    let abs_ws = if ws.is_absolute() {
        ws.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| AdrHealthError::UsageOrLimit(format!("failed reading cwd: {e}")))?
            .join(ws)
    };
    let ws_meta = fs::symlink_metadata(&abs_ws).map_err(|e| {
        AdrHealthError::UsageOrLimit(format!(
            "failed inspecting workspace `{}`: {e}",
            abs_ws.display()
        ))
    })?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return Err(AdrHealthError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: workspace `{}` must be a real non-symlink directory",
            abs_ws.display()
        )));
    }
    // Canonicalize once so parent OS/mount symlinks strictly above `ws_root` are tolerated while
    // every downward walk inside `canon_ws_root` enforces strict `O_NOFOLLOW`.
    let canon_ws_root = fs::canonicalize(&abs_ws).map_err(|e| {
        AdrHealthError::UsageOrLimit(format!("failed canonicalizing `{}`: {e}", abs_ws.display()))
    })?;

    let dot_git = canon_ws_root.join(".git");
    let (has_git, shallow_repo) = match fs::symlink_metadata(&dot_git) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {
            let shallow = fs::symlink_metadata(dot_git.join("shallow")).is_ok();
            (true, shallow)
        }
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
            // Linked git worktree: probe shallow status via bounded git command.
            let shallow = matches!(
                run_git_bounded_capture(
                    &canon_ws_root,
                    &["rev-parse", "--is-shallow-repository"],
                    Duration::from_secs(2),
                    64,
                ),
                GitCaptureOutcome::Ok(bytes) if std::str::from_utf8(&bytes).is_ok_and(|s| s.trim() == "true")
            );
            (true, shallow)
        }
        _ => (false, false),
    };

    let (docs_adr_present, adr_files) = scan_docs_adr_files_nofollow(&canon_ws_root, expected_euid)?;
    let (external_decision_uids, external_decision_files, ext_sandbox_restricted) =
        scan_external_decisions_uids_nofollow(&canon_ws_root, expected_euid, strictly_local)?;

    let mut governance_sandbox_restricted = ext_sandbox_restricted;
    let rule_ids = scan_workspace_rule_ids_nofollow(&canon_ws_root, expected_euid, strictly_local)?;
    let (constitution_axiom_ids, constitution_axioms) =
        match Constitution::load_from_workspace(&canon_ws_root) {
            Ok((c, true)) => {
                let ids = c
                    .axioms
                    .iter()
                    .map(|a| a.id.trim().to_ascii_uppercase())
                    .filter(|id| !id.is_empty())
                    .collect::<HashSet<_>>();
                (ids, c.axioms)
            }
            Ok((_, false)) => (HashSet::new(), Vec::new()),
            Err(e) if is_os_sandbox_eperm_io(&e) || is_os_sandbox_eperm_msg(&e.to_string()) => {
                governance_sandbox_restricted = true;
                (HashSet::new(), Vec::new())
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(AdrHealthError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: {e}"
                )));
            }
            Err(_) => (HashSet::new(), Vec::new()),
        };

    let policy_lock = match verify_policy_lock_nofollow(&canon_ws_root) {
        Ok(l) => l,
        Err(msg) if is_os_sandbox_eperm_msg(&msg) => {
            governance_sandbox_restricted = true;
            None
        }
        Err(msg) => return Err(AdrHealthError::Tamper(msg)),
    };
    let maintainers = match MaintainersRegistry::load_from_workspace_nofollow(&canon_ws_root) {
        Ok(m) => m,
        Err(e) if is_os_sandbox_eperm_io(&e) || is_os_sandbox_eperm_msg(&e.to_string()) => {
            governance_sandbox_restricted = true;
            None
        }
        Err(e) => return Err(AdrHealthError::Tamper(e.to_string())),
    };

    let tracked_files = if has_git {
        match collect_tracked_files_git(&canon_ws_root, expected_euid) {
            Some(list) if !list.is_empty() => list,
            _ => collect_workspace_files_walk_fallback(&canon_ws_root),
        }
    } else {
        collect_workspace_files_walk_fallback(&canon_ws_root)
    };

    let mut tracked_set = HashSet::with_capacity(tracked_files.len());
    let mut tracked_top_dirs = HashSet::new();
    let mut tracked_dirs = HashSet::new();
    let mut tracked_file_stems_lower = HashSet::new();
    for rel in &tracked_files {
        tracked_set.insert(rel.clone());
        if let Some((top, _)) = rel.split_once('/') {
            tracked_top_dirs.insert(top.to_string());
        }
        let mut cur = rel.as_str();
        while let Some((dir, _)) = cur.rsplit_once('/') {
            if !tracked_dirs.insert(dir.to_string()) {
                break;
            }
            cur = dir;
        }
        if let Some(stem) = Path::new(rel).file_stem().and_then(|s| s.to_str()) {
            let low = stem.trim().to_ascii_lowercase();
            if low.len() >= 3 {
                tracked_file_stems_lower.insert(low);
            }
        }
    }

    Ok(WorkspaceContext {
        canon_ws_root,
        has_git,
        shallow_repo,
        docs_adr_present,
        adr_files,
        external_decision_uids,
        external_decision_files,
        rule_ids,
        constitution_axiom_ids,
        constitution_axioms,
        tracked_files,
        tracked_set,
        tracked_top_dirs,
        tracked_dirs,
        tracked_file_stems_lower,
        policy_lock,
        maintainers,
        governance_sandbox_restricted,
    })
}

fn walk_rel_nofollow(
    canon_ws_root: &Path,
    rel_path: &str,
    expected_euid: u32,
    require_regular_file: bool,
) -> bool {
    if path_is_secret_or_git(rel_path) {
        return false;
    }
    let norm = rel_path.trim().replace('\\', "/");
    let mut cur = canon_ws_root.to_path_buf();
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() || segs.contains(&"..") {
        return false;
    }
    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() || meta.uid() != expected_euid {
            return false;
        }
        let is_last = idx + 1 == segs.len();
        if !is_last && !meta.is_dir() {
            return false;
        }
        if is_last {
            return if require_regular_file {
                meta.file_type().is_file()
            } else {
                meta.file_type().is_file() || meta.is_dir()
            };
        }
    }
    false
}

pub(crate) fn regular_file_exists_under_ws_nofollow(
    canon_ws_root: &Path,
    rel_path: &str,
    expected_euid: u32,
) -> bool {
    walk_rel_nofollow(canon_ws_root, rel_path, expected_euid, true)
}

pub(crate) fn path_exists_under_ws_nofollow(
    canon_ws_root: &Path,
    rel_path: &str,
    expected_euid: u32,
) -> bool {
    walk_rel_nofollow(canon_ws_root, rel_path, expected_euid, false)
}

const MAX_RULES_WALK_DEPTH: usize = 8;
const MAX_RULES_FILES_CAP: usize = 256;
const MAX_RULE_FILE_BYTES: usize = 256 * 1024;

fn rule_yaml_str_field<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Result<Option<&'a str>, ()> {
    match map.get(serde_yaml::Value::String(key.to_string())) {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(serde_yaml::Value::String(s)) => {
            let t = s.trim();
            Ok((!t.is_empty()).then_some(t))
        }
        Some(_) => Err(()),
    }
}

fn rule_mapping_egress_allowed(
    map: &serde_yaml::Mapping,
    inherited_sens: Option<&str>,
    inherited_epistemic: Option<&str>,
) -> bool {
    let Ok(own_sens) = rule_yaml_str_field(map, "sensitivity") else {
        return false;
    };
    let Ok(own_epistemic) = rule_yaml_str_field(map, "epistemic_status") else {
        return false;
    };
    let Ok(own_status) = rule_yaml_str_field(map, "status") else {
        return false;
    };
    let eff_sens = own_sens.or(inherited_sens);
    let eff_epistemic = own_epistemic.or(own_status).or(inherited_epistemic);
    let sens_ok = eff_sens.is_some_and(|s| {
        s.eq_ignore_ascii_case("public") || s.eq_ignore_ascii_case("shareable")
    });
    let ep_ok = eff_epistemic.is_some_and(|e| {
        e.eq_ignore_ascii_case("HUMAN_VERIFIED") || e.eq_ignore_ascii_case("CONSTITUTIONAL")
    });
    sens_ok && ep_ok
}

fn collect_rule_yaml_files_nofollow(
    dir: &Path,
    expected_euid: u32,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), AdrHealthError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| AdrHealthError::UsageOrLimit(format!("read_dir `{}`: {e}", dir.display())))?;
    let mut children: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    children.sort();
    for path in children {
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            AdrHealthError::UsageOrLimit(format!("lstat `{}`: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() || meta.uid() != expected_euid {
            return Err(AdrHealthError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or foreign-owned rule path `{}`",
                path.display()
            )));
        }
        if meta.is_dir() {
            if depth >= MAX_RULES_WALK_DEPTH {
                return Err(AdrHealthError::UsageOrLimit(format!(
                    "`.cortex/rules` recursion depth exceeded {MAX_RULES_WALK_DEPTH}"
                )));
            }
            collect_rule_yaml_files_nofollow(&path, expected_euid, depth + 1, out)?;
        } else if meta.file_type().is_file() {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml") {
                if out.len() >= MAX_RULES_FILES_CAP {
                    return Err(AdrHealthError::UsageOrLimit(format!(
                        "`.cortex/rules` file count exceeded {MAX_RULES_FILES_CAP}"
                    )));
                }
                out.push(path);
            }
        }
    }
    Ok(())
}

/// Bounded `O_NOFOLLOW` scan of `.cortex/rules/**/*.{yml,yaml}` collecting visible rule IDs
/// while enforcing fail-closed document-level and per-rule `sensitivity` + `epistemic_status`
/// filtering under non-`strictly_local` egress (`ADR-20261222-BD73E9` §4.3).
fn scan_workspace_rule_ids_nofollow(
    canon_ws_root: &Path,
    expected_euid: u32,
    strictly_local: bool,
) -> Result<HashSet<String>, AdrHealthError> {
    let mut cur = canon_ws_root.to_path_buf();
    for seg in [".cortex", "rules"] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashSet::new()),
            Err(e) if is_os_sandbox_eperm_io(&e) => return Ok(HashSet::new()),
            Err(e) => {
                return Err(AdrHealthError::UsageOrLimit(format!(
                    "failed inspecting `{}`: {e}",
                    cur.display()
                )));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != expected_euid {
                    return Err(AdrHealthError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlink/non-dir/foreign-owned `{}`",
                        cur.display()
                    )));
                }
            }
        }
    }
    let mut paths = Vec::new();
    collect_rule_yaml_files_nofollow(&cur, expected_euid, 0, &mut paths)?;
    let mut ids = HashSet::new();
    for path in paths {
        let Ok(mut f) = crate::fs_safe::open_read_nofollow(&path) else {
            continue;
        };
        let Ok(meta) = f.metadata() else { continue };
        if !meta.file_type().is_file()
            || meta.uid() != expected_euid
            || meta.len() > MAX_RULE_FILE_BYTES as u64
        {
            continue;
        }
        let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_RULE_FILE_BYTES) + 1);
        if (&mut f).take((MAX_RULE_FILE_BYTES + 1) as u64).read_to_end(&mut buf).is_err()
            || buf.len() > MAX_RULE_FILE_BYTES
        {
            continue;
        }
        let Ok(raw) = String::from_utf8(buf) else { continue };
        for doc in serde_yaml::Deserializer::from_str(&raw) {
            let Ok(val) = serde::Deserialize::deserialize(doc) else { continue };
            let Some(map) = serde_yaml::Value::as_mapping(&val) else { continue };
            if let Some(seq) = map
                .get(serde_yaml::Value::String("rules".to_string()))
                .and_then(serde_yaml::Value::as_sequence)
            {
                let (doc_sens, doc_ep) = if strictly_local {
                    (None, None)
                } else {
                    let Ok(s_opt) = rule_yaml_str_field(map, "sensitivity") else { continue };
                    let Ok(e_opt) = rule_yaml_str_field(map, "epistemic_status") else { continue };
                    let Ok(st_opt) = rule_yaml_str_field(map, "status") else { continue };
                    let ep_opt = e_opt.or(st_opt);
                    if s_opt.is_some_and(|s| {
                        !s.eq_ignore_ascii_case("public") && !s.eq_ignore_ascii_case("shareable")
                    }) {
                        continue;
                    }
                    if ep_opt.is_some_and(|e| {
                        !e.eq_ignore_ascii_case("HUMAN_VERIFIED")
                            && !e.eq_ignore_ascii_case("CONSTITUTIONAL")
                    }) {
                        continue;
                    }
                    (s_opt, ep_opt)
                };
                for item in seq {
                    if let Some(m) = item.as_mapping()
                        && (strictly_local || rule_mapping_egress_allowed(m, doc_sens, doc_ep))
                        && let Ok(Some(id)) = rule_yaml_str_field(m, "id")
                    {
                        ids.insert(id.to_string());
                    }
                }
            } else if (strictly_local || rule_mapping_egress_allowed(map, None, None))
                && let Ok(Some(id)) = rule_yaml_str_field(map, "id")
            {
                ids.insert(id.to_string());
            }
        }
    }
    Ok(ids)
}
