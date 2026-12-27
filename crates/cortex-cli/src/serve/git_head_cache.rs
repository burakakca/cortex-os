//! Symlink-free, EUID-verified, stat-fingerprinted `.git/HEAD` resolution cache for
//! `CortexCoreBackend` (`O_NOFOLLOW | O_NONBLOCK`, zero file reads on warm hits).

#![forbid(unsafe_code)]

use super::backend_ops_policy::{
    current_unix_secs_and_ns, is_file_stat_cache_safe_at, stat_fingerprint_from_meta,
};
use super::{CortexCoreBackend, FileStatFingerprint, MAX_POLICY_CACHE_WORKSPACES};
use crate::ipc::current_euid;
use cortex_core::fs_safe::{is_macos_os_root_symlink, verify_no_symlink_chain_full};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

const MAX_GIT_POINTER_FILE_BYTES: u64 = 4096;
const MAX_GIT_HEAD_OR_REF_BYTES: u64 = 1024;
const MAX_PACKED_REFS_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SYMREF_DEPTH: usize = 2;
const MAX_REF_PATH_COMPONENTS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DotGitFingerprint {
    Dir { dev: u64, ino: u64 },
    File(FileStatFingerprint),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CommondirStatState {
    NotApplicable,
    Checked(Option<FileStatFingerprint>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RefChainStatEntry {
    pub(crate) base_dir: PathBuf,
    pub(crate) rel_path: String,
    pub(crate) stat: Option<FileStatFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PackedRefsStatState {
    NotChecked,
    Checked(Option<FileStatFingerprint>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitHeadStatFingerprint {
    pub(crate) dot_git: DotGitFingerprint,
    pub(crate) wt_git_dir: PathBuf,
    pub(crate) common_git_dir: PathBuf,
    pub(crate) commondir_file: CommondirStatState,
    pub(crate) head: FileStatFingerprint,
    pub(crate) ref_chain: Vec<RefChainStatEntry>,
    pub(crate) packed_refs: PackedRefsStatState,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedGitHead {
    pub(crate) fingerprint: GitHeadStatFingerprint,
    pub(crate) head_sha: Option<String>,
}

enum WalkFileStat {
    Found(PathBuf, FileStatFingerprint),
    NotFound,
    Rejected,
}

enum ParsedRefTarget {
    Oid(String),
    Symref(String),
}

fn is_git_head_fingerprint_cache_safe(fp: &GitHeadStatFingerprint) -> bool {
    let (now_secs, now_ns) = current_unix_secs_and_ns();
    let safe = |f: &FileStatFingerprint| is_file_stat_cache_safe_at(f, now_secs, now_ns);
    let dot_git_ok = match &fp.dot_git {
        DotGitFingerprint::Dir { .. } => true,
        DotGitFingerprint::File(f) => safe(f),
    };
    let commondir_ok = match &fp.commondir_file {
        CommondirStatState::NotApplicable | CommondirStatState::Checked(None) => true,
        CommondirStatState::Checked(Some(f)) => safe(f),
    };
    let packed_ok = match &fp.packed_refs {
        PackedRefsStatState::NotChecked | PackedRefsStatState::Checked(None) => true,
        PackedRefsStatState::Checked(Some(f)) => safe(f),
    };
    dot_git_ok
        && commondir_ok
        && safe(&fp.head)
        && fp
            .ref_chain
            .iter()
            .all(|entry| entry.stat.as_ref().is_none_or(safe))
        && packed_ok
}

fn verify_real_dir_euid(dir: &Path, expected_euid: u32) -> Option<(u64, u64)> {
    verify_no_symlink_chain_full(dir).ok()?;
    let meta = fs::symlink_metadata(dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != expected_euid {
        return None;
    }
    Some((meta.dev(), meta.ino()))
}

fn lexical_normalize_no_os_root_escape(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty() || path.to_string_lossy().contains('\0') {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir => {
                if !matches!(out.components().next_back(), Some(Component::Normal(_)))
                    || is_macos_os_root_symlink(&out)
                {
                    return None;
                }
                out.pop();
            }
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

fn resolve_linked_dir_nofollow(base: &Path, raw_target: &str, expected_euid: u32) -> Option<PathBuf> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let raw = if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        base.join(trimmed)
    };
    verify_no_symlink_chain_full(&raw).ok()?;
    let norm = lexical_normalize_no_os_root_escape(&raw)?;
    verify_real_dir_euid(&norm, expected_euid)?;
    Some(norm)
}

fn is_valid_git_ref_rel_path(rel: &str) -> bool {
    if !rel.starts_with("refs/")
        || rel.ends_with('/')
        || rel.contains('\0')
        || rel.contains('\\')
        || rel.contains("..")
        || rel.chars().any(char::is_control)
    {
        return false;
    }
    let mut count = 0usize;
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg.starts_with('.') || seg.ends_with(".lock") {
            return false;
        }
        count += 1;
        if count > MAX_REF_PATH_COMPONENTS {
            return false;
        }
    }
    count >= 2
}

fn is_per_worktree_ref(ref_rel: &str) -> bool {
    ref_rel.starts_with("refs/bisect/")
        || ref_rel.starts_with("refs/worktree/")
        || ref_rel.starts_with("refs/rewritten/")
}

fn walk_and_stat_rel_file_euid_nofollow(
    base_dir: &Path,
    rel_path: &str,
    expected_euid: u32,
) -> WalkFileStat {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\0')
        || rel_path.contains('\\')
    {
        return WalkFileStat::Rejected;
    }
    let mut parts = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return WalkFileStat::Rejected;
        }
        parts.push(seg);
        if parts.len() > MAX_REF_PATH_COMPONENTS {
            return WalkFileStat::Rejected;
        }
    }
    let mut cursor = base_dir.to_path_buf();
    for seg in &parts[..parts.len() - 1] {
        cursor.push(seg);
        match fs::symlink_metadata(&cursor) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return WalkFileStat::NotFound,
            Err(_) => return WalkFileStat::Rejected,
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != expected_euid {
                    return WalkFileStat::Rejected;
                }
            }
        }
    }
    cursor.push(parts[parts.len() - 1]);
    match fs::symlink_metadata(&cursor) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => WalkFileStat::NotFound,
        Err(_) => WalkFileStat::Rejected,
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.file_type().is_file()
                || meta.uid() != expected_euid
            {
                WalkFileStat::Rejected
            } else {
                WalkFileStat::Found(cursor, stat_fingerprint_from_meta(&meta))
            }
        }
    }
}

fn read_bounded_bytes_nofollow_euid(
    path: &Path,
    max_bytes: u64,
    expected_euid: u32,
) -> Option<(Vec<u8>, FileStatFingerprint)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.uid() != expected_euid
        || meta.len() > max_bytes
    {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.file_type().is_file() || fmeta.uid() != expected_euid || fmeta.len() > max_bytes {
        return None;
    }
    let mut bytes = Vec::with_capacity((fmeta.len() as usize).min(4096));
    (&file).take(max_bytes + 1).read_to_end(&mut bytes).ok()?;
    if (bytes.len() as u64) > max_bytes || bytes.contains(&0) {
        return None;
    }
    Some((bytes, stat_fingerprint_from_meta(&fmeta)))
}

fn parse_git_oid_bytes(raw: &[u8]) -> Option<String> {
    let trimmed = raw.trim_ascii();
    if (trimmed.len() == 40 || trimmed.len() == 64) && trimmed.iter().all(u8::is_ascii_hexdigit) {
        std::str::from_utf8(trimmed)
            .ok()
            .map(str::to_ascii_lowercase)
    } else {
        None
    }
}

fn parse_head_or_ref_content(bytes: &[u8]) -> Option<ParsedRefTarget> {
    let first_line = bytes.split(|&b| b == b'\n').next()?.trim_ascii();
    if let Some(oid) = parse_git_oid_bytes(first_line) {
        return Some(ParsedRefTarget::Oid(oid));
    }
    let line_str = std::str::from_utf8(first_line).ok()?;
    let target = line_str.strip_prefix("ref:")?.trim();
    (!target.is_empty()).then(|| ParsedRefTarget::Symref(target.to_string()))
}

fn lookup_packed_ref_bytes(bytes: &[u8], target_ref: &str) -> Option<String> {
    let target = target_ref.as_bytes();
    for raw_line in bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line[0] == b'#' || line[0] == b'^' {
            continue;
        }
        let Some(space_pos) = line.iter().position(|&b| b == b' ') else {
            continue;
        };
        let (sha_bytes, name_bytes) = (&line[..space_pos], &line[space_pos + 1..]);
        if name_bytes == target {
            return parse_git_oid_bytes(sha_bytes);
        }
    }
    None
}

struct ResolvedGitDirs {
    dot_git: DotGitFingerprint,
    wt_git_dir: PathBuf,
    common_git_dir: PathBuf,
    commondir_file: CommondirStatState,
}

fn resolve_git_dirs_strict(workspace_root: &Path, expected_euid: u32) -> Option<ResolvedGitDirs> {
    verify_no_symlink_chain_full(workspace_root).ok()?;
    let dot_git_path = workspace_root.join(".git");
    let dot_meta = fs::symlink_metadata(&dot_git_path).ok()?;
    if dot_meta.file_type().is_symlink() || dot_meta.uid() != expected_euid {
        return None;
    }
    if dot_meta.is_dir() {
        return Some(ResolvedGitDirs {
            dot_git: DotGitFingerprint::Dir {
                dev: dot_meta.dev(),
                ino: dot_meta.ino(),
            },
            wt_git_dir: dot_git_path.clone(),
            common_git_dir: dot_git_path,
            commondir_file: CommondirStatState::NotApplicable,
        });
    }
    if !dot_meta.file_type().is_file() {
        return None;
    }
    let (ptr_bytes, dot_fp) =
        read_bounded_bytes_nofollow_euid(&dot_git_path, MAX_GIT_POINTER_FILE_BYTES, expected_euid)?;
    let ptr_str = std::str::from_utf8(&ptr_bytes).ok()?;
    let raw_target = ptr_str.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
    let wt_git_dir = resolve_linked_dir_nofollow(workspace_root, raw_target, expected_euid)?;
    let (common_git_dir, commondir_file) =
        match walk_and_stat_rel_file_euid_nofollow(&wt_git_dir, "commondir", expected_euid) {
            WalkFileStat::NotFound => (wt_git_dir.clone(), CommondirStatState::Checked(None)),
            WalkFileStat::Rejected => return None,
            WalkFileStat::Found(cm_path, _) => {
                let (cm_bytes, cm_fp) = read_bounded_bytes_nofollow_euid(
                    &cm_path,
                    MAX_GIT_POINTER_FILE_BYTES,
                    expected_euid,
                )?;
                let cm_str = std::str::from_utf8(&cm_bytes).ok()?;
                let common = resolve_linked_dir_nofollow(&wt_git_dir, cm_str, expected_euid)?;
                if !wt_git_dir.starts_with(&common) {
                    return None;
                }
                (common, CommondirStatState::Checked(Some(cm_fp)))
            }
        };
    Some(ResolvedGitDirs {
        dot_git: DotGitFingerprint::File(dot_fp),
        wt_git_dir,
        common_git_dir,
        commondir_file,
    })
}

fn lookup_packed_ref_with_stat(
    common_git_dir: &Path,
    ref_rel: &str,
    expected_euid: u32,
) -> Option<(PackedRefsStatState, Option<String>)> {
    match walk_and_stat_rel_file_euid_nofollow(common_git_dir, "packed-refs", expected_euid) {
        WalkFileStat::NotFound => Some((PackedRefsStatState::Checked(None), None)),
        WalkFileStat::Rejected => None,
        WalkFileStat::Found(packed_path, packed_stat) => {
            if packed_stat.len > MAX_PACKED_REFS_BYTES {
                return Some((PackedRefsStatState::Checked(Some(packed_stat)), None));
            }
            let (bytes, fstat) = read_bounded_bytes_nofollow_euid(
                &packed_path,
                MAX_PACKED_REFS_BYTES,
                expected_euid,
            )?;
            let sha = lookup_packed_ref_bytes(&bytes, ref_rel);
            Some((PackedRefsStatState::Checked(Some(fstat)), sha))
        }
    }
}

fn resolve_symref_chain(
    dirs: &ResolvedGitDirs,
    initial_ref: String,
    expected_euid: u32,
) -> Option<(Vec<RefChainStatEntry>, PackedRefsStatState, Option<String>)> {
    let mut ref_chain = Vec::new();
    let mut visited = Vec::with_capacity(MAX_SYMREF_DEPTH + 1);
    let mut cur_ref = initial_ref;
    for depth in 0..MAX_SYMREF_DEPTH {
        if !is_valid_git_ref_rel_path(&cur_ref) || visited.contains(&cur_ref) {
            return Some((ref_chain, PackedRefsStatState::NotChecked, None));
        }
        visited.push(cur_ref.clone());
        let base_dir = if dirs.wt_git_dir == dirs.common_git_dir || is_per_worktree_ref(&cur_ref) {
            &dirs.wt_git_dir
        } else {
            &dirs.common_git_dir
        };
        match walk_and_stat_rel_file_euid_nofollow(base_dir, &cur_ref, expected_euid) {
            WalkFileStat::Rejected => return None,
            WalkFileStat::NotFound => {
                ref_chain.push(RefChainStatEntry {
                    base_dir: base_dir.to_path_buf(),
                    rel_path: cur_ref.clone(),
                    stat: None,
                });
                if is_per_worktree_ref(&cur_ref) {
                    return Some((ref_chain, PackedRefsStatState::NotChecked, None));
                }
                let (packed_state, sha_opt) =
                    lookup_packed_ref_with_stat(&dirs.common_git_dir, &cur_ref, expected_euid)?;
                return Some((ref_chain, packed_state, sha_opt));
            }
            WalkFileStat::Found(ref_path, _) => {
                let (bytes, fstat) = read_bounded_bytes_nofollow_euid(
                    &ref_path,
                    MAX_GIT_HEAD_OR_REF_BYTES,
                    expected_euid,
                )?;
                ref_chain.push(RefChainStatEntry {
                    base_dir: base_dir.to_path_buf(),
                    rel_path: cur_ref.clone(),
                    stat: Some(fstat),
                });
                match parse_head_or_ref_content(&bytes) {
                    Some(ParsedRefTarget::Oid(oid)) => {
                        return Some((ref_chain, PackedRefsStatState::NotChecked, Some(oid)));
                    }
                    Some(ParsedRefTarget::Symref(next_ref)) if depth + 1 < MAX_SYMREF_DEPTH => {
                        cur_ref = next_ref;
                    }
                    _ => return Some((ref_chain, PackedRefsStatState::NotChecked, None)),
                }
            }
        }
    }
    Some((ref_chain, PackedRefsStatState::NotChecked, None))
}

fn resolve_git_head_uncached(
    workspace_root: &Path,
    expected_euid: u32,
) -> Option<(GitHeadStatFingerprint, Option<String>)> {
    let dirs = resolve_git_dirs_strict(workspace_root, expected_euid)?;
    let head_path = match walk_and_stat_rel_file_euid_nofollow(&dirs.wt_git_dir, "HEAD", expected_euid) {
        WalkFileStat::Found(p, _) => p,
        WalkFileStat::NotFound | WalkFileStat::Rejected => return None,
    };
    let (head_bytes, head_fp) =
        read_bounded_bytes_nofollow_euid(&head_path, MAX_GIT_HEAD_OR_REF_BYTES, expected_euid)?;
    let (ref_chain, packed_refs, head_sha) = match parse_head_or_ref_content(&head_bytes) {
        Some(ParsedRefTarget::Oid(oid)) => (Vec::new(), PackedRefsStatState::NotChecked, Some(oid)),
        Some(ParsedRefTarget::Symref(target_ref)) => {
            resolve_symref_chain(&dirs, target_ref, expected_euid)?
        }
        None => (Vec::new(), PackedRefsStatState::NotChecked, None),
    };
    let fp = GitHeadStatFingerprint {
        dot_git: dirs.dot_git,
        wt_git_dir: dirs.wt_git_dir,
        common_git_dir: dirs.common_git_dir,
        commondir_file: dirs.commondir_file,
        head: head_fp,
        ref_chain,
        packed_refs,
    };
    Some((fp, head_sha))
}

fn stat_matches_optional(actual: WalkFileStat, expected: &Option<FileStatFingerprint>) -> bool {
    match (actual, expected) {
        (WalkFileStat::Found(_, s), Some(exp)) => s == *exp,
        (WalkFileStat::NotFound, None) => true,
        _ => false,
    }
}

fn validate_git_head_fingerprint(
    workspace_root: &Path,
    fp: &GitHeadStatFingerprint,
    expected_euid: u32,
) -> bool {
    if verify_no_symlink_chain_full(workspace_root).is_err() {
        return false;
    }
    let dot_git_path = workspace_root.join(".git");
    let Ok(dot_meta) = fs::symlink_metadata(&dot_git_path) else {
        return false;
    };
    if dot_meta.file_type().is_symlink() || dot_meta.uid() != expected_euid {
        return false;
    }
    match &fp.dot_git {
        DotGitFingerprint::Dir { dev, ino } => {
            if !dot_meta.is_dir()
                || dot_meta.dev() != *dev
                || dot_meta.ino() != *ino
                || fp.commondir_file != CommondirStatState::NotApplicable
            {
                return false;
            }
        }
        DotGitFingerprint::File(exp) => {
            if !dot_meta.file_type().is_file()
                || stat_fingerprint_from_meta(&dot_meta) != *exp
                || verify_real_dir_euid(&fp.wt_git_dir, expected_euid).is_none()
            {
                return false;
            }
            let CommondirStatState::Checked(ref exp_cm) = fp.commondir_file else {
                return false;
            };
            if !stat_matches_optional(
                walk_and_stat_rel_file_euid_nofollow(&fp.wt_git_dir, "commondir", expected_euid),
                exp_cm,
            ) {
                return false;
            }
            if fp.common_git_dir != fp.wt_git_dir
                && (verify_real_dir_euid(&fp.common_git_dir, expected_euid).is_none()
                    || !fp.wt_git_dir.starts_with(&fp.common_git_dir))
            {
                return false;
            }
        }
    }
    if !stat_matches_optional(
        walk_and_stat_rel_file_euid_nofollow(&fp.wt_git_dir, "HEAD", expected_euid),
        &Some(fp.head.clone()),
    ) {
        return false;
    }
    for entry in &fp.ref_chain {
        if !stat_matches_optional(
            walk_and_stat_rel_file_euid_nofollow(&entry.base_dir, &entry.rel_path, expected_euid),
            &entry.stat,
        ) {
            return false;
        }
    }
    match &fp.packed_refs {
        PackedRefsStatState::NotChecked => true,
        PackedRefsStatState::Checked(exp) => stat_matches_optional(
            walk_and_stat_rel_file_euid_nofollow(&fp.common_git_dir, "packed-refs", expected_euid),
            exp,
        ),
    }
}

pub(crate) fn resolve_cached_git_head_sha_with_euid(
    cache: &Mutex<HashMap<PathBuf, CachedGitHead>>,
    workspace_root: &Path,
    expected_euid: u32,
) -> Option<String> {
    let cache_key = workspace_root.to_path_buf();
    let cached_opt = {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&cache_key).cloned()
    };
    if let Some(cached) = cached_opt
        && validate_git_head_fingerprint(workspace_root, &cached.fingerprint, expected_euid)
    {
        return cached.head_sha;
    }

    for _attempt in 0..2 {
        let Some((fp, sha_opt)) = resolve_git_head_uncached(workspace_root, expected_euid) else {
            cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&cache_key);
            return None;
        };
        if !validate_git_head_fingerprint(workspace_root, &fp, expected_euid) {
            continue;
        }
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if is_git_head_fingerprint_cache_safe(&fp) {
            if guard.len() >= MAX_POLICY_CACHE_WORKSPACES && !guard.contains_key(&cache_key) {
                guard.clear();
            }
            guard.insert(
                cache_key,
                CachedGitHead {
                    fingerprint: fp,
                    head_sha: sha_opt.clone(),
                },
            );
        } else {
            // Evict any stale entry when a recent commit falls inside the coarse-mtime guard
            // window while still returning the freshly verified HEAD SHA immediately.
            guard.remove(&cache_key);
        }
        return sha_opt;
    }

    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&cache_key);
    None
}

impl CortexCoreBackend {
    /// Resolve `workspace_root`'s current Git `HEAD` commit SHA using the stat-fingerprinted
    /// zero-read warm cache (failing open to `None` on non-Git repos, unborn branches, reftable,
    /// oversized `packed-refs`, symlink tampering, or EUID mismatch).
    pub(crate) fn resolve_cached_git_head_sha(&self, workspace_root: &Path) -> Option<String> {
        resolve_cached_git_head_sha_with_euid(&self.git_head_cache, workspace_root, current_euid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::backend_ops_policy::{is_file_stat_cache_safe, is_file_stat_cache_safe_at};
    use std::os::unix::fs::symlink;
    use std::time::Duration;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cx-git-head-cache-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("mkdir test dir");
        dir
    }

    #[test]
    fn detached_loose_packed_reftable_unborn_and_chained_symref_resolution_with_cache_coherence() {
        let base = temp_test_dir("core");
        let ws = base.join("repo");
        fs::create_dir_all(ws.join(".git/refs/heads")).expect("mkdir .git");
        let cache: Mutex<HashMap<PathBuf, CachedGitHead>> = Mutex::new(HashMap::new());
        let euid = current_euid();

        let sha1 = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
        let sha2 = "9999888877776666555544443333222211110000";
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // 1. Detached 40-hex and 64-hex HEAD.
        fs::write(ws.join(".git/HEAD"), format!("{}\n", sha1.to_ascii_uppercase())).unwrap();
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &ws, euid).as_deref(),
            Some(sha1)
        );
        fs::write(ws.join(".git/HEAD"), format!("{sha256}\r\n")).unwrap();
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &ws, euid).as_deref(),
            Some(sha256)
        );

        // 2. Loose ref shadows oversized (> 2 MiB) packed-refs and populates warm cache after 60ms.
        fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(ws.join(".git/refs/heads/main"), format!("{sha1}\n")).unwrap();
        fs::write(
            ws.join(".git/packed-refs"),
            vec![b'#'; (MAX_PACKED_REFS_BYTES as usize) + 64],
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &ws, euid).as_deref(),
            Some(sha1)
        );
        {
            let guard = cache.lock().unwrap();
            let entry = guard.get(&ws).expect("loose ref must populate cache");
            assert_eq!(entry.fingerprint.packed_refs, PackedRefsStatState::NotChecked);
        }

        // Creating unrelated .git/index.lock mutates .git dir mtime without invalidating cache.
        fs::write(ws.join(".git/index.lock"), "lock").unwrap();
        fs::remove_file(ws.join(".git/index.lock")).unwrap();
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &ws, euid).as_deref(),
            Some(sha1)
        );
        assert!(cache.lock().unwrap().contains_key(&ws));

        // 3. Updating loose ref inside coarse-mtime window evicts stale entry and returns new SHA.
        fs::write(ws.join(".git/refs/heads/main"), format!("{sha2}\n")).unwrap();
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &ws, euid).as_deref(),
            Some(sha2)
        );
        assert!(
            !cache.lock().unwrap().contains_key(&ws),
            "fresh commit inside coarse-mtime guard must evict prior cached entry"
        );

        // 4. Removing loose ref falls back to oversized packed-refs -> fail open None.
        fs::remove_file(ws.join(".git/refs/heads/main")).unwrap();
        assert_eq!(resolve_cached_git_head_sha_with_euid(&cache, &ws, euid), None);

        // 5. Valid packed-refs with CRLF, comments, peeled lines, and non-UTF-8 sibling line.
        let mut packed = Vec::new();
        packed.extend_from_slice(b"# pack-refs with: peeled\r\n");
        packed.extend_from_slice(sha1.as_bytes());
        packed.extend_from_slice(b" refs/heads/nonutf8-\xFF\xFE\r\n");
        packed.extend_from_slice(sha2.as_bytes());
        packed.extend_from_slice(b" refs/heads/main\r\n");
        packed.extend_from_slice(b"^0000000000000000000000000000000000000000\r\n");
        fs::write(ws.join(".git/packed-refs"), &packed).unwrap();
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &ws, euid).as_deref(),
            Some(sha2)
        );
        // Creating a new loose ref invalidates the cached packed-refs entry immediately.
        fs::write(ws.join(".git/refs/heads/main"), format!("{sha1}\n")).unwrap();
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &ws, euid).as_deref(),
            Some(sha1)
        );

        // 6. Chained symrefs: depth 2 succeeds; depth 3 and cycles fail open to None.
        fs::write(ws.join(".git/HEAD"), "ref: refs/heads/alias\n").unwrap();
        fs::write(ws.join(".git/refs/heads/alias"), "ref: refs/heads/main\n").unwrap();
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &ws, euid).as_deref(),
            Some(sha1)
        );
        fs::write(ws.join(".git/refs/heads/main"), "ref: refs/heads/depth3\n").unwrap();
        fs::write(ws.join(".git/refs/heads/depth3"), format!("{sha2}\n")).unwrap();
        assert_eq!(resolve_cached_git_head_sha_with_euid(&cache, &ws, euid), None);
        fs::write(ws.join(".git/refs/heads/main"), "ref: refs/heads/alias\n").unwrap();
        assert_eq!(resolve_cached_git_head_sha_with_euid(&cache, &ws, euid), None);

        // 7. Reftable dummy HEAD and unborn branch fail open to None.
        fs::write(ws.join(".git/HEAD"), "ref: refs/heads/.invalid\n").unwrap();
        assert_eq!(resolve_cached_git_head_sha_with_euid(&cache, &ws, euid), None);
        fs::write(ws.join(".git/HEAD"), "ref: refs/heads/unborn\n").unwrap();
        assert_eq!(resolve_cached_git_head_sha_with_euid(&cache, &ws, euid), None);

        // 8. Non-Git directory returns None and evicts any prior entry.
        fs::remove_dir_all(ws.join(".git")).unwrap();
        assert_eq!(resolve_cached_git_head_sha_with_euid(&cache, &ws, euid), None);
        assert!(!cache.lock().unwrap().contains_key(&ws));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn linked_worktree_commondir_containment_symlink_and_euid_checks_fail_closed_to_none() {
        let base = temp_test_dir("worktree-sec");
        let main_git = base.join("main/.git");
        let wt_git = main_git.join("worktrees/wt1");
        let wt_ws = base.join("wt1");
        fs::create_dir_all(main_git.join("refs/heads")).unwrap();
        fs::create_dir_all(wt_git.join("refs/worktree")).unwrap();
        fs::create_dir_all(&wt_ws).unwrap();

        let sha_main = "1111111111111111111111111111111111111111";
        let sha_wt = "2222222222222222222222222222222222222222";
        fs::write(main_git.join("refs/heads/main"), format!("{sha_main}\n")).unwrap();
        fs::write(wt_git.join("refs/worktree/local"), format!("{sha_wt}\n")).unwrap();
        fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        fs::write(wt_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            wt_ws.join(".git"),
            format!("gitdir: {}\n", wt_git.display()),
        )
        .unwrap();

        let cache: Mutex<HashMap<PathBuf, CachedGitHead>> = Mutex::new(HashMap::new());
        let euid = current_euid();
        std::thread::sleep(Duration::from_millis(60));

        // Shared ref resolves from common_git_dir; per-worktree ref resolves from wt_git_dir.
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &wt_ws, euid).as_deref(),
            Some(sha_main)
        );
        assert!(cache.lock().unwrap().contains_key(&wt_ws));

        fs::write(wt_git.join("HEAD"), "ref: refs/worktree/local\n").unwrap();
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &wt_ws, euid).as_deref(),
            Some(sha_wt)
        );

        // Missing per-worktree ref must NEVER consult `common_git_dir/packed-refs`.
        fs::write(
            main_git.join("packed-refs"),
            format!("{sha_main} refs/bisect/bad\n{sha_main} refs/worktree/phantom\n"),
        )
        .unwrap();
        fs::write(wt_git.join("HEAD"), "ref: refs/bisect/bad\n").unwrap();
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &wt_ws, euid),
            None
        );

        // Malformed ref paths with `.`, `//`, or `..` inside segments must be rejected strictly.
        for bad_ref in [
            "refs/heads/./main",
            "refs/heads//main",
            "refs/heads/foo..bar",
            "refs/heads/.",
        ] {
            assert!(!is_valid_git_ref_rel_path(bad_ref), "must reject `{bad_ref}`");
            fs::write(wt_git.join("HEAD"), format!("ref: {bad_ref}\n")).unwrap();
            assert_eq!(
                resolve_cached_git_head_sha_with_euid(&cache, &wt_ws, euid),
                None,
                "HEAD pointing to `{bad_ref}` must fail open to None"
            );
        }

        // Wrong EUID fails open to None and evicts cache.
        assert_eq!(
            resolve_cached_git_head_sha_with_euid(&cache, &wt_ws, euid.wrapping_add(1)),
            None
        );

        // Escaping commondir outside containment (`!wt_git_dir.starts_with(&common)`) rejected.
        let outside = base.join("outside_git");
        fs::create_dir_all(outside.join("refs/heads")).unwrap();
        fs::write(outside.join("refs/heads/main"), format!("{sha_main}\n")).unwrap();
        fs::write(wt_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(wt_git.join("commondir"), format!("{}\n", outside.display())).unwrap();
        assert_eq!(resolve_cached_git_head_sha_with_euid(&cache, &wt_ws, euid), None);

        // Symlinked intermediate `refs/heads` directory is rejected on both cold and warm paths.
        fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        fs::remove_dir_all(main_git.join("refs/heads")).unwrap();
        symlink(outside.join("refs/heads"), main_git.join("refs/heads")).unwrap();
        assert_eq!(resolve_cached_git_head_sha_with_euid(&cache, &wt_ws, euid), None);

        // Shared stat cache-safety helper rejects invalid nanos and same-second coarse mtimes.
        let bad_nanos = FileStatFingerprint {
            dev: 1,
            ino: 1,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 1_000_000_000,
            ctime_secs: 1_700_000_000,
            ctime_nanos: 0,
            len: 40,
        };
        assert!(!is_file_stat_cache_safe(&bad_nanos));
        let coarse_same_sec = FileStatFingerprint {
            dev: 1,
            ino: 1,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            ctime_secs: 1_700_000_000,
            ctime_nanos: 0,
            len: 40,
        };
        assert!(!is_file_stat_cache_safe_at(
            &coarse_same_sec,
            1_700_000_000,
            1_700_000_000_900_000_000
        ));
        assert!(is_file_stat_cache_safe_at(
            &coarse_same_sec,
            1_700_000_001,
            1_700_000_001_000_000_000
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
