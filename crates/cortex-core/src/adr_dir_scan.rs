//! Shared recursive `O_NOFOLLOW` ADR directory resolver, bounded Markdown scanner,
//! fail-closed boilerplate filter, and staged-ADR path predicate.

#![forbid(unsafe_code)]

use crate::adr_id::{MAX_ADR_SCAN_DEPTH, MAX_ADR_SCAN_ENTRIES};
use crate::adr_registry::{MAX_ADR_FILE_BYTES, is_forbidden_bidi_or_zw_char};
use crate::fs_safe::open_read_nofollow;
use crate::grants::{GrantTier, OperationKind, classify_raw_rel_segments_for_op};
use crate::ipc_auth::resolve_cortex_git_token_path;
use crate::path_policy_glob::RepoPathPolicy;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Conventional ADR directories probed in priority order for opt-in auto-discovery.
pub const ADR_AUTO_DISCOVERY_DIRS: &[&str] = &[
    "docs/adr",
    "docs/decisions",
    "doc/adr",
    "doc/architecture/decisions",
    "docs/architecture-decisions",
    "docs/architecture/decisions",
    "docs/decision_records",
    "adr",
];

/// Maximum leading bytes inspected to decide whether an oversized boilerplate file
/// (README, index, or template Markdown doc) carries CORTEX frontmatter.
pub const MAX_BOILERPLATE_HEADER_PEEK_BYTES: usize = 4 * 1024;

const CORTEX_FRONTMATTER_KEYS: &[&str] = &[
    "uid",
    "epistemic_status",
    "stamped_blake3",
    "cortex_stamp",
    "cortex_bound_blake3",
    "cortex_sig",
    "cortex_signer",
    "cortex_sigs",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdrDirScanError {
    /// Symlink, non-regular entry, foreign EUID, workspace escape, or `.git`/secret path (`EXIT 78`).
    Tamper(String),
    /// Explicit `--dir` target does not exist (`EXIT 64`).
    NotFound(String),
    /// Invalid `--dir` shape, depth/entry limit, or non-tamper I/O error (`EXIT 64`).
    UsageOrLimit(String),
    /// OS sandbox `EPERM` on directory/file access.
    SandboxRestricted(String),
}

impl fmt::Display for AdrDirScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tamper(m)
            | Self::NotFound(m)
            | Self::UsageOrLimit(m)
            | Self::SandboxRestricted(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AdrDirScanError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdrFileReadFailure {
    SizeLimitExceeded(usize),
    InvalidUtf8OrNul(String),
}

#[derive(Debug, Clone)]
pub struct ResolvedAdrDir {
    pub abs_dir: PathBuf,
    pub rel_dir: String,
    pub is_canonical_docs_adr: bool,
}

#[derive(Debug, Clone)]
pub struct ScannedAdrFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub dir_rel_path: String,
    pub content: Result<String, AdrFileReadFailure>,
}

/// Return `true` iff `err` is strictly an OS sandbox denial (`libc::EPERM`).
pub fn is_sandbox_eperm(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EPERM)
}

/// Return `true` when `rel_path` (or any of its ancestor prefixes) targets any `.git` segment
/// or any read-restricted secret path under `grants::tiers`.
pub fn path_is_secret_or_git(rel_path: &str) -> bool {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return true;
    }
    let norm = trimmed.replace('\\', "/");
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() || segs.iter().any(|seg| seg.eq_ignore_ascii_case(".git")) {
        return true;
    }
    let mut prefix = String::new();
    for (idx, seg) in segs.iter().enumerate() {
        if idx > 0 {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if classify_raw_rel_segments_for_op(
            &prefix,
            &[],
            &RepoPathPolicy::empty(),
            OperationKind::Read,
        ) != GrantTier::NormalWorkspace
        {
            return true;
        }
    }
    false
}

/// Return `true` when `ws_root` carries any CORTEX workspace marker (`_genesis`, `.cortex`,
/// `_cortex`, `policy.lock.json`, or `<common_git_dir>/cortex/ws_cap.token`). Strictly read-only.
pub fn is_cortex_initialized_workspace(ws_root: &Path) -> bool {
    for marker in ["_genesis", ".cortex", "_cortex", "policy.lock.json"] {
        if fs::symlink_metadata(ws_root.join(marker)).is_ok() {
            return true;
        }
    }
    if fs::symlink_metadata(ws_root.join(".git")).is_ok()
        && let Ok((_, token_path)) = resolve_cortex_git_token_path(ws_root)
        && fs::symlink_metadata(&token_path).is_ok()
    {
        return true;
    }
    false
}

/// Return `true` iff `path` ends with `.md` or `.markdown` (ASCII case-insensitive).
pub fn is_markdown_adr_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
}

/// Return `true` iff `rel_path` is a safe workspace-relative staged ADR Markdown path under
/// `docs/adr/`, `_cortex/decisions/`, or `adr/` (ASCII case-insensitive, `.md`/`.markdown`).
pub fn is_staged_adr_candidate_path(rel_path: &str) -> bool {
    let trimmed = rel_path.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.starts_with('/')
    {
        return false;
    }
    let segs: Vec<&str> = trimmed.split('/').collect();
    if segs.len() < 2
        || segs
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return false;
    }
    if !is_markdown_adr_extension(Path::new(trimmed)) {
        return false;
    }
    (segs.len() >= 3 && segs[0].eq_ignore_ascii_case("docs") && segs[1].eq_ignore_ascii_case("adr"))
        || (segs.len() >= 3
            && segs[0].eq_ignore_ascii_case("_cortex")
            && segs[1].eq_ignore_ascii_case("decisions"))
        || segs[0].eq_ignore_ascii_case("adr")
}

fn is_placeholder_numbered_template_stem(stem: &str) -> bool {
    let rest = match stem.strip_prefix("adr") {
        Some(after_adr) => after_adr
            .strip_prefix('-')
            .or_else(|| after_adr.strip_prefix('_'))
            .unwrap_or(after_adr),
        None => stem,
    };
    let Some(sep_idx) = rest.find(['-', '_']) else {
        return false;
    };
    let prefix = &rest[..sep_idx];
    let suffix = &rest[sep_idx + 1..];
    if prefix.is_empty() {
        return false;
    }
    let bytes = prefix.as_bytes();
    let all_placeholder = bytes.iter().all(|&b| b == b'0')
        || bytes.iter().all(|&b| b == b'n')
        || bytes.iter().all(|&b| b == b'x');
    all_placeholder
        && matches!(
            suffix,
            "template" | "adr-template" | "adr_template" | "madr-template" | "madr_template"
        )
}

/// Return `true` when `path`'s leaf filename is a conventional non-ADR index, README, or
/// unnumbered/zero-placeholder template Markdown doc (never matching real numbered ADRs).
pub fn is_boilerplate_adr_leaf(path: &Path) -> bool {
    if !is_markdown_adr_extension(path) {
        return false;
    }
    let Some(stem) = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
    else {
        return false;
    };
    matches!(
        stem.as_str(),
        "readme"
            | "index"
            | "template"
            | "adr-template"
            | "adr_template"
            | "madr-template"
            | "madr_template"
            | "decision-template"
            | "decision_template"
            | "record-template"
            | "record_template"
    ) || is_placeholder_numbered_template_stem(&stem)
}

pub(crate) fn line_leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

pub(crate) fn compute_yaml_root_indent(lines: &[&str]) -> usize {
    lines
        .iter()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            if line.starts_with('\t') {
                return Some(0);
            }
            Some(line_leading_spaces(line))
        })
        .min()
        .unwrap_or(0)
}

pub(crate) fn decode_yaml_key(raw: &str) -> String {
    let t = raw.trim();
    if let Ok(decoded) = crate::yaml_lite_scalars::clean_key(t) {
        return decoded.trim().to_string();
    }
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].trim().to_string()
    } else {
        t.to_string()
    }
}

fn lines_contain_cortex_frontmatter_key(lines: &[&str]) -> bool {
    let root_indent = compute_yaml_root_indent(lines);
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with('\t') && line_leading_spaces(line) != root_indent {
            continue;
        }
        let Some((raw_key, _)) = trimmed.split_once(':') else {
            continue;
        };
        let key = decode_yaml_key(raw_key);
        if CORTEX_FRONTMATTER_KEYS
            .iter()
            .any(|k| key.eq_ignore_ascii_case(k))
        {
            return true;
        }
    }
    false
}

/// Return `true` iff `raw` opens with YAML frontmatter containing any CORTEX identity or sealing
/// key, or fails closed (`true`) when a `---` opener is unclosed.
pub fn has_cortex_frontmatter_markers(raw: &str) -> bool {
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut lines = stripped.lines();
    let Some(first) = lines.next() else {
        return false;
    };
    if first.trim() != "---" {
        return false;
    }
    let mut header_lines = Vec::new();
    let mut closed = false;
    for line in lines {
        let t = line.trim();
        if t == "---" || t == "..." {
            closed = true;
            break;
        }
        header_lines.push(line);
    }
    if !closed {
        return true;
    }
    lines_contain_cortex_frontmatter_key(&header_lines)
}

fn is_oversized_boilerplate_head_bytes(peek: &[u8]) -> bool {
    if peek.contains(&0) {
        return false;
    }
    let head = match std::str::from_utf8(peek) {
        Ok(s) => s,
        Err(e) if e.error_len().is_none() => match std::str::from_utf8(&peek[..e.valid_up_to()]) {
            Ok(s) => s,
            Err(_) => return false,
        },
        Err(_) => return false,
    };
    let stripped = head.strip_prefix('\u{feff}').unwrap_or(head);
    let mut lines = stripped.lines();
    let Some(first) = lines.next() else {
        return true;
    };
    if first.trim() != "---" {
        return true;
    }
    let mut header_lines = Vec::new();
    for line in lines {
        let t = line.trim();
        if t == "---" || t == "..." {
            return !lines_contain_cortex_frontmatter_key(&header_lines);
        }
        header_lines.push(line);
    }
    false
}

/// Return `true` iff `rel_path` is a conventional non-ADR boilerplate leaf whose staged Git
/// index blob (`:0:<rel_path>`) carries no CORTEX frontmatter markers.
pub fn is_staged_boilerplate_blob(repo_root: &Path, rel_path: &str) -> bool {
    let p = Path::new(rel_path);
    if !is_boilerplate_adr_leaf(p) {
        return false;
    }
    let spec = format!(":0:{rel_path}");
    let Ok(mut child) = std::process::Command::new("git")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(repo_root)
        .args(["show", &spec])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    let mut buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout
            .take((MAX_ADR_FILE_BYTES + 1) as u64)
            .read_to_end(&mut buf);
    }
    let oversized = buf.len() > MAX_ADR_FILE_BYTES;
    if oversized {
        let _ = child.kill();
        let _ = child.wait();
        let peek = &buf[..buf.len().min(MAX_BOILERPLATE_HEADER_PEEK_BYTES)];
        return is_oversized_boilerplate_head_bytes(peek);
    }
    if !child.wait().is_ok_and(|s| s.success()) {
        return false;
    }
    if buf.contains(&0) {
        return false;
    }
    std::str::from_utf8(&buf).is_ok_and(|txt| is_skippable_non_adr_boilerplate(p, txt))
}

/// Return `true` iff `path` is a conventional non-ADR boilerplate file (README, index, or
/// unnumbered/placeholder template) without any CORTEX frontmatter keys.
pub fn is_skippable_non_adr_boilerplate(path: &Path, raw: &str) -> bool {
    is_boilerplate_adr_leaf(path) && !has_cortex_frontmatter_markers(raw)
}

/// Canonicalize `ws` once after verifying it is a real non-symlink directory.
pub fn canonicalize_workspace_root_nofollow(ws: &Path) -> Result<PathBuf, AdrDirScanError> {
    let abs_ws = if ws.is_absolute() {
        ws.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| AdrDirScanError::UsageOrLimit(format!("failed reading cwd: {e}")))?
            .join(ws)
    };
    let ws_meta = fs::symlink_metadata(&abs_ws).map_err(|e| {
        if is_sandbox_eperm(&e) {
            AdrDirScanError::SandboxRestricted(format!("sandbox EPERM inspecting `{}`: {e}", abs_ws.display()))
        } else {
            AdrDirScanError::UsageOrLimit(format!("failed inspecting workspace `{}`: {e}", abs_ws.display()))
        }
    })?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return Err(AdrDirScanError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: workspace `{}` must be a real non-symlink directory",
            abs_ws.display()
        )));
    }
    fs::canonicalize(&abs_ws).map_err(|e| {
        AdrDirScanError::UsageOrLimit(format!("failed canonicalizing `{}`: {e}", abs_ws.display()))
    })
}

fn validate_raw_dir_override_syntax(raw: &Path) -> Result<String, AdrDirScanError> {
    let raw_str = raw.to_str().ok_or_else(|| {
        AdrDirScanError::UsageOrLimit("ADR `--dir` path must be valid UTF-8".to_string())
    })?;
    if raw_str.trim().is_empty() {
        return Err(AdrDirScanError::Tamper(
            "POLICY_TAMPER_DETECTED: ADR `--dir` path must not be empty".to_string(),
        ));
    }
    if raw_str.contains('\0') || raw_str.contains('\\') {
        return Err(AdrDirScanError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing unsafe ADR `--dir` path `{raw_str}`"
        )));
    }
    for (idx, ch) in raw_str.char_indices() {
        if ch.is_control() || is_forbidden_bidi_or_zw_char(idx, ch) {
            return Err(AdrDirScanError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing control/bidi character in `--dir` `{raw_str}`"
            )));
        }
    }
    if raw
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(AdrDirScanError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing `..` traversal in `--dir` `{raw_str}`"
        )));
    }
    Ok(raw_str.to_string())
}

fn extract_confined_rel_segments(
    canon_ws_root: &Path,
    raw: &Path,
) -> Result<Vec<String>, AdrDirScanError> {
    let _ = validate_raw_dir_override_syntax(raw)?;
    if !raw.is_absolute() {
        let mut segs = Vec::new();
        for comp in raw.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(os) => {
                    let s = os.to_string_lossy().into_owned();
                    if !s.is_empty() {
                        segs.push(s);
                    }
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(AdrDirScanError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: unsafe component in `--dir` `{}`",
                        raw.display()
                    )));
                }
            }
        }
        return Ok(segs);
    }

    // Walk prefixes top-down WITHOUT canonicalizing `raw` upfront so internal symlinks inside
    // `canon_ws_root` are never masked, while OS mount symlinks strictly above `canon_ws_root`
    // (such as `/var` -> `/private/var`) remain supported.
    let comps: Vec<Component<'_>> = raw.components().collect();
    let mut prefix = PathBuf::new();
    let mut matched_idx = None;
    for (idx, comp) in comps.iter().enumerate() {
        prefix.push(comp);
        if fs::canonicalize(&prefix).ok().as_deref() == Some(canon_ws_root) {
            matched_idx = Some(idx);
            break;
        }
    }
    let Some(start_idx) = matched_idx else {
        return Err(AdrDirScanError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: `--dir` `{}` escapes workspace `{}`",
            raw.display(),
            canon_ws_root.display()
        )));
    };
    let mut segs = Vec::new();
    for comp in &comps[start_idx + 1..] {
        match comp {
            Component::CurDir => {}
            Component::Normal(os) => {
                let s = os.to_string_lossy().into_owned();
                if !s.is_empty() {
                    segs.push(s);
                }
            }
            _ => {
                return Err(AdrDirScanError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: unsafe component in `--dir` `{}`",
                    raw.display()
                )));
            }
        }
    }
    Ok(segs)
}

fn verify_dir_segments_nofollow(
    canon_ws_root: &Path,
    segments: &[&str],
    expected_euid: u32,
) -> Result<Option<PathBuf>, AdrDirScanError> {
    let mut cur = canon_ws_root.to_path_buf();
    for seg in segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if is_sandbox_eperm(&e) => {
                return Err(AdrDirScanError::SandboxRestricted(format!(
                    "sandbox EPERM inspecting `{}`: {e}",
                    cur.display()
                )));
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(AdrDirScanError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                    cur.display()
                )));
            }
            Err(e) => {
                return Err(AdrDirScanError::UsageOrLimit(format!(
                    "failed inspecting `{}`: {e}",
                    cur.display()
                )));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(AdrDirScanError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlink or non-directory `{}`",
                        cur.display()
                    )));
                }
                if meta.uid() != expected_euid {
                    return Err(AdrDirScanError::Tamper(format!(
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

/// Resolve an explicit workspace-confined `--dir` or probe `ADR_AUTO_DISCOVERY_DIRS` (when
/// `allow_auto_discovery == true`) / canonical `docs/adr` (when `false`) via strict `O_NOFOLLOW`.
pub fn resolve_adr_dir_nofollow(
    canon_ws_root: &Path,
    dir_override: Option<&Path>,
    allow_auto_discovery: bool,
    expected_euid: u32,
) -> Result<Option<ResolvedAdrDir>, AdrDirScanError> {
    if let Some(raw_override) = dir_override {
        let segs = extract_confined_rel_segments(canon_ws_root, raw_override)?;
        if segs.is_empty() {
            return Err(AdrDirScanError::Tamper(
                "POLICY_TAMPER_DETECTED: ADR `--dir` must reference a subdirectory beneath the workspace root (not `.`)"
                    .to_string(),
            ));
        }
        let rel_dir = segs.join("/");
        if path_is_secret_or_git(&rel_dir) {
            return Err(AdrDirScanError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing secret or `.git` path in `--dir`: `{rel_dir}`"
            )));
        }
        let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let Some(abs_dir) = verify_dir_segments_nofollow(canon_ws_root, &seg_refs, expected_euid)?
        else {
            return Err(AdrDirScanError::NotFound(format!(
                "ADR directory not found: `{rel_dir}`"
            )));
        };
        let is_canonical_docs_adr = match verify_dir_segments_nofollow(
            canon_ws_root,
            &["docs", "adr"],
            expected_euid,
        ) {
            Ok(Some(real_docs_adr)) => {
                fs::canonicalize(&real_docs_adr).ok() == fs::canonicalize(&abs_dir).ok()
            }
            Ok(None) | Err(_) => false,
        };
        return Ok(Some(ResolvedAdrDir {
            abs_dir,
            rel_dir,
            is_canonical_docs_adr,
        }));
    }

    let candidates: &[&str] = if allow_auto_discovery {
        ADR_AUTO_DISCOVERY_DIRS
    } else {
        &["docs/adr"]
    };
    for cand in candidates {
        let segs: Vec<&str> = cand.split('/').collect();
        if let Some(abs_dir) = verify_dir_segments_nofollow(canon_ws_root, &segs, expected_euid)? {
            return Ok(Some(ResolvedAdrDir {
                abs_dir,
                rel_dir: (*cand).to_string(),
                is_canonical_docs_adr: *cand == "docs/adr",
            }));
        }
    }
    Ok(None)
}

fn can_skip_oversized_boilerplate(file: &mut fs::File, path: &Path) -> bool {
    if !is_boilerplate_adr_leaf(path) {
        return false;
    }
    let mut peek = Vec::new();
    let read_res = file
        .take(MAX_BOILERPLATE_HEADER_PEEK_BYTES as u64)
        .read_to_end(&mut peek);
    if read_res.is_err() {
        return false;
    }
    is_oversized_boilerplate_head_bytes(&peek)
}

/// Read a single regular ADR file via `O_NOFOLLOW | O_NONBLOCK`, verifying `fstat` regular-file
/// type, current EUID, and the `<= 64 KiB` cap. Returns `Ok(None)` strictly when `skip_boilerplate`
/// is `true` and the verified file is skippable non-ADR boilerplate.
pub fn read_adr_file_nofollow(
    path: &Path,
    expected_euid: u32,
    skip_boilerplate: bool,
) -> Result<Option<Result<String, AdrFileReadFailure>>, AdrDirScanError> {
    let mut file = open_read_nofollow(path).map_err(|e| {
        if is_sandbox_eperm(&e) {
            AdrDirScanError::SandboxRestricted(format!("sandbox EPERM opening `{}`: {e}", path.display()))
        } else if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
            || e.kind() == io::ErrorKind::InvalidData
        {
            AdrDirScanError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular ADR `{}`: {e}",
                path.display()
            ))
        } else {
            AdrDirScanError::UsageOrLimit(format!("failed opening `{}`: {e}", path.display()))
        }
    })?;
    let meta = file.metadata().map_err(|e| {
        AdrDirScanError::UsageOrLimit(format!("fstat `{}` failed: {e}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(AdrDirScanError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: non-regular entry `{}`",
            path.display()
        )));
    }
    if meta.uid() != expected_euid {
        return Err(AdrDirScanError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
            path.display(),
            meta.uid()
        )));
    }
    if meta.len() > MAX_ADR_FILE_BYTES as u64 {
        if skip_boilerplate && can_skip_oversized_boilerplate(&mut file, path) {
            return Ok(None);
        }
        return Ok(Some(Err(AdrFileReadFailure::SizeLimitExceeded(
            meta.len() as usize,
        ))));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).saturating_add(1));
    (&mut file)
        .take((MAX_ADR_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| {
            AdrDirScanError::UsageOrLimit(format!("failed reading `{}`: {e}", path.display()))
        })?;
    if buf.len() > MAX_ADR_FILE_BYTES {
        return Ok(Some(Err(AdrFileReadFailure::SizeLimitExceeded(buf.len()))));
    }
    if buf.contains(&0) {
        return Ok(Some(Err(AdrFileReadFailure::InvalidUtf8OrNul(
            "ADR file contains disallowed NUL byte".to_string(),
        ))));
    }
    let text = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            return Ok(Some(Err(AdrFileReadFailure::InvalidUtf8OrNul(format!(
                "ADR file is not valid UTF-8: {e}"
            )))));
        }
    };
    if skip_boilerplate && is_skippable_non_adr_boilerplate(path, &text) {
        return Ok(None);
    }
    Ok(Some(Ok(text)))
}

fn sorted_dir_children(dir: &Path) -> Result<Vec<PathBuf>, AdrDirScanError> {
    let rd = fs::read_dir(dir).map_err(|e| {
        if is_sandbox_eperm(&e) {
            AdrDirScanError::SandboxRestricted(format!("sandbox EPERM reading `{}`: {e}", dir.display()))
        } else {
            AdrDirScanError::UsageOrLimit(format!("failed reading `{}`: {e}", dir.display()))
        }
    })?;
    let mut children = Vec::new();
    for ent_res in rd {
        let ent = ent_res.map_err(|e| {
            AdrDirScanError::UsageOrLimit(format!("failed reading dir entry in `{}`: {e}", dir.display()))
        })?;
        children.push(ent.path());
    }
    children.sort();
    Ok(children)
}

/// Recursively scan a resolved ADR directory via `O_NOFOLLOW`, enforcing depth (`<= 4`), entry
/// (`<= 512`), file size (`<= 64 KiB`), symlink, non-regular, EUID, and `.git`/secret checks.
pub fn scan_adr_dir_recursive_nofollow(
    canon_ws_root: &Path,
    resolved_dir: &ResolvedAdrDir,
    expected_euid: u32,
    skip_boilerplate: bool,
) -> Result<Vec<ScannedAdrFile>, AdrDirScanError> {
    let mut files = Vec::new();
    let mut scanned_entries = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(resolved_dir.abs_dir.clone(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        for path in sorted_dir_children(&dir)? {
            let rel_path = path
                .strip_prefix(canon_ws_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            // Exclude `.git` and secret paths strictly BEFORE any `lstat` syscall (`AX-001`).
            if path_is_secret_or_git(&rel_path) {
                continue;
            }
            let meta = fs::symlink_metadata(&path).map_err(|e| {
                if is_sandbox_eperm(&e) {
                    AdrDirScanError::SandboxRestricted(format!("sandbox EPERM lstat `{}`: {e}", path.display()))
                } else if e.raw_os_error() == Some(libc::ELOOP) {
                    AdrDirScanError::Tamper(format!("POLICY_TAMPER_DETECTED: symlink loop at `{}`", path.display()))
                } else {
                    AdrDirScanError::UsageOrLimit(format!("failed lstat `{}`: {e}", path.display()))
                }
            })?;
            if meta.file_type().is_symlink() {
                return Err(AdrDirScanError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink `{}` inside `{}`",
                    path.display(),
                    resolved_dir.rel_dir
                )));
            }
            if meta.uid() != expected_euid {
                return Err(AdrDirScanError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
                    path.display(),
                    meta.uid()
                )));
            }
            if meta.is_dir() {
                if depth >= MAX_ADR_SCAN_DEPTH {
                    return Err(AdrDirScanError::UsageOrLimit(format!(
                        "ADR scan depth exceeded limit ({MAX_ADR_SCAN_DEPTH}) at `{}`",
                        path.display()
                    )));
                }
                stack.push((path, depth + 1));
                continue;
            }
            if !meta.file_type().is_file() {
                return Err(AdrDirScanError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing non-regular entry `{}` inside `{}`",
                    path.display(),
                    resolved_dir.rel_dir
                )));
            }
            scanned_entries += 1;
            if scanned_entries > MAX_ADR_SCAN_ENTRIES {
                return Err(AdrDirScanError::UsageOrLimit(format!(
                    "ADR scan entry count exceeded limit ({MAX_ADR_SCAN_ENTRIES})"
                )));
            }
            if !is_markdown_adr_extension(&path) {
                continue;
            }
            let Some(content) = read_adr_file_nofollow(&path, expected_euid, skip_boilerplate)?
            else {
                continue;
            };
            let dir_rel_path = path
                .strip_prefix(&resolved_dir.abs_dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            files.push(ScannedAdrFile {
                abs_path: path,
                rel_path,
                dir_rel_path,
                content,
            });
        }
    }

    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc_auth::current_euid;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fresh_tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cx-adr-dir-scan-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_auto_discovery_and_confines_dir_override() {
        let ws = fresh_tmp("resolve");
        let canon = canonicalize_workspace_root_nofollow(&ws).unwrap();
        let euid = current_euid();

        // Missing docs/adr returns Ok(None).
        assert!(resolve_adr_dir_nofollow(&canon, None, false, euid).unwrap().is_none());
        assert!(resolve_adr_dir_nofollow(&canon, None, true, euid).unwrap().is_none());

        // `docs/decisions` discovered ONLY when `allow_auto_discovery == true`.
        fs::create_dir_all(ws.join("docs/decisions")).unwrap();
        assert!(resolve_adr_dir_nofollow(&canon, None, false, euid).unwrap().is_none());
        let found = resolve_adr_dir_nofollow(&canon, None, true, euid)
            .unwrap()
            .expect("docs/decisions discovered");
        assert_eq!(found.rel_dir, "docs/decisions");
        assert!(!found.is_canonical_docs_adr);

        // Rejects `.`, `..`, backslash, `.git`, `.env/sub`, and outside absolute paths.
        assert!(matches!(
            resolve_adr_dir_nofollow(&canon, Some(Path::new(".")), false, euid),
            Err(AdrDirScanError::Tamper(_))
        ));
        assert!(matches!(
            resolve_adr_dir_nofollow(&canon, Some(Path::new(".env/sub")), false, euid),
            Err(AdrDirScanError::Tamper(_))
        ));
        assert!(matches!(
            resolve_adr_dir_nofollow(&canon, Some(Path::new("../escape")), false, euid),
            Err(AdrDirScanError::Tamper(_))
        ));
        assert!(matches!(
            resolve_adr_dir_nofollow(&canon, Some(Path::new("docs\\decisions")), false, euid),
            Err(AdrDirScanError::Tamper(_))
        ));
        assert!(matches!(
            resolve_adr_dir_nofollow(&canon, Some(Path::new(".git")), false, euid),
            Err(AdrDirScanError::Tamper(_))
        ));
        assert!(matches!(
            resolve_adr_dir_nofollow(&canon, Some(Path::new("docs/missing")), false, euid),
            Err(AdrDirScanError::NotFound(_))
        ));

        // Internal symlink inside workspace rejected even via absolute path.
        let target = ws.join("real_decisions");
        fs::create_dir_all(&target).unwrap();
        symlink(&target, ws.join("docs/sym_decisions")).unwrap();
        let abs_sym = ws.join("docs/sym_decisions");
        assert!(matches!(
            resolve_adr_dir_nofollow(&canon, Some(&abs_sym), false, euid),
            Err(AdrDirScanError::Tamper(_))
        ));

        // Valid absolute path inside workspace succeeds.
        let abs_ok = ws.join("docs/decisions");
        let resolved_abs = resolve_adr_dir_nofollow(&canon, Some(&abs_ok), false, euid)
            .unwrap()
            .unwrap();
        assert_eq!(resolved_abs.rel_dir, "docs/decisions");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn skips_non_cortex_boilerplate_and_checks_staged_predicate() {
        let ws = fresh_tmp("boilerplate");
        fs::create_dir_all(ws.join("docs/decisions")).unwrap();
        fs::write(ws.join("docs/decisions/README.md"), "# Decisions\nIndex\n").unwrap();
        fs::write(
            ws.join("docs/decisions/adr-template.md"),
            "---\nstatus: \"{proposed | accepted}\"\ndate: {YYYY-MM-DD}\n---\n# Title\n",
        )
        .unwrap();
        fs::write(
            ws.join("docs/decisions/index.md"),
            "---\nuid: ADR-INDEX-REAL\nepistemic_status: PROVISIONAL\n---\n# Real ADR\n",
        )
        .unwrap();
        fs::write(
            ws.join("docs/decisions/0001-use-rust.markdown"),
            "# 1. Use Rust\n\nDate: 2026-01-15\n\n## Status\n\nAccepted\n",
        )
        .unwrap();
        // Oversized > 64 KiB plain README is skipped; oversized README with unclosed `---` fails size cap.
        let mut big_plain = String::from("# Big Index\n");
        big_plain.push_str(&"x".repeat(70 * 1024));
        fs::write(ws.join("docs/decisions/README.md"), &big_plain).unwrap();

        let canon = canonicalize_workspace_root_nofollow(&ws).unwrap();
        let euid = current_euid();
        let resolved = resolve_adr_dir_nofollow(&canon, None, true, euid).unwrap().unwrap();
        let files = scan_adr_dir_recursive_nofollow(&canon, &resolved, euid, true).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec![
                "docs/decisions/0001-use-rust.markdown",
                "docs/decisions/index.md",
            ]
        );

        assert!(is_staged_adr_candidate_path("docs/adr/0001-test.md"));
        assert!(is_staged_adr_candidate_path("Docs/ADR/0001-test.MARKDOWN"));
        assert!(is_staged_adr_candidate_path("_cortex/decisions/ext.md"));
        assert!(is_staged_adr_candidate_path("adr/0001-test.md"));
        assert!(!is_staged_adr_candidate_path("README.md"));
        assert!(!is_staged_adr_candidate_path("docs/README.md"));
        assert!(!is_staged_adr_candidate_path("docs/adr/../README.md"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn regression_h3_h5_c1_symlink_docs_adr_secret_prelstat_and_unclosed_readme() {
        let ws = fresh_tmp("sec-regressions");
        fs::create_dir_all(ws.join("docs/decisions")).unwrap();
        // H-3: symlink `docs/adr -> docs/decisions` must NEVER let `--dir docs/decisions`
        // masquerade as canonical `docs/adr` (`is_canonical_docs_adr` stays `false`).
        symlink(ws.join("docs/decisions"), ws.join("docs/adr")).unwrap();

        // H-5: symlinked `.env` inside scanned dir is skipped BEFORE `lstat` (no Tamper oracle).
        symlink("/etc/hosts", ws.join("docs/decisions/.env")).unwrap();

        // C-1: unclosed `---` and root-indented/escaped CORTEX markers in `README.md` are NOT skipped.
        fs::write(
            ws.join("docs/decisions/README.md"),
            "---\n  \"\\x75id\": ADR-HIDDEN\n# unclosed\n",
        )
        .unwrap();
        fs::write(
            ws.join("docs/decisions/index.md"),
            "---\n  \"\\x73tamped_blake3\": deadbeef\n---\n# Tampered Index\n",
        )
        .unwrap();

        let canon = canonicalize_workspace_root_nofollow(&ws).unwrap();
        let euid = current_euid();
        let resolved = resolve_adr_dir_nofollow(
            &canon,
            Some(Path::new("docs/decisions")),
            true,
            euid,
        )
        .unwrap()
        .unwrap();
        assert!(!resolved.is_canonical_docs_adr);

        let files = scan_adr_dir_recursive_nofollow(&canon, &resolved, euid, true).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec!["docs/decisions/README.md", "docs/decisions/index.md"]
        );
        assert!(has_cortex_frontmatter_markers("---\n  \"\\x75id\": ADR-1\n---\n"));
        assert!(has_cortex_frontmatter_markers("---\nuid: ADR-1\n# unclosed\n"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn resolves_all_eight_auto_discovery_dirs_with_precedence_and_non_vanilla_isolation() {
        assert_eq!(
            ADR_AUTO_DISCOVERY_DIRS,
            &[
                "docs/adr",
                "docs/decisions",
                "doc/adr",
                "doc/architecture/decisions",
                "docs/architecture-decisions",
                "docs/architecture/decisions",
                "docs/decision_records",
                "adr",
            ]
        );
        let euid = current_euid();

        // Each newly added OSS convention is discovered strictly when `allow_auto_discovery == true`
        // and ignored when `allow_auto_discovery == false` (non-vanilla pinned to `docs/adr`).
        for dir in [
            "docs/architecture-decisions",
            "docs/architecture/decisions",
            "docs/decision_records",
            "adr",
        ] {
            let ws = fresh_tmp("auto8");
            fs::create_dir_all(ws.join(dir)).unwrap();
            let canon = canonicalize_workspace_root_nofollow(&ws).unwrap();
            assert!(
                resolve_adr_dir_nofollow(&canon, None, false, euid)
                    .unwrap()
                    .is_none(),
                "non-vanilla must ignore {dir}"
            );
            let found = resolve_adr_dir_nofollow(&canon, None, true, euid)
                .unwrap()
                .expect("vanilla auto-discovery should find dir");
            assert_eq!(found.rel_dir, dir);
            assert!(!found.is_canonical_docs_adr);
            let _ = fs::remove_dir_all(&ws);
        }

        // Original entries keep strict precedence over appended entries, and `adr` is last.
        let ws = fresh_tmp("precedence");
        fs::create_dir_all(ws.join("adr")).unwrap();
        fs::create_dir_all(ws.join("docs/decision_records")).unwrap();
        let canon = canonicalize_workspace_root_nofollow(&ws).unwrap();
        assert_eq!(
            resolve_adr_dir_nofollow(&canon, None, true, euid)
                .unwrap()
                .unwrap()
                .rel_dir,
            "docs/decision_records"
        );
        fs::create_dir_all(ws.join("docs/architecture-decisions")).unwrap();
        assert_eq!(
            resolve_adr_dir_nofollow(&canon, None, true, euid)
                .unwrap()
                .unwrap()
                .rel_dir,
            "docs/architecture-decisions"
        );
        fs::create_dir_all(ws.join("docs/decisions")).unwrap();
        assert_eq!(
            resolve_adr_dir_nofollow(&canon, None, true, euid)
                .unwrap()
                .unwrap()
                .rel_dir,
            "docs/decisions"
        );
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        let canonical = resolve_adr_dir_nofollow(&canon, None, true, euid)
            .unwrap()
            .unwrap();
        assert_eq!(canonical.rel_dir, "docs/adr");
        assert!(canonical.is_canonical_docs_adr);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn zero_fp_boilerplate_leaf_skips_templates_and_keeps_numbered_adrs() {
        for skip in [
            "README.md",
            "readme.markdown",
            "index.md",
            "template.md",
            "adr-template.md",
            "adr_template.md",
            "madr-template.md",
            "madr_template.md",
            "decision-template.md",
            "decision_template.md",
            "record-template.md",
            "record_template.md",
            "adr000-template.md",
            "0000-template.md",
            "000-adr-template.md",
            "adr-0000-madr-template.md",
            "nnnn-adr-template.markdown",
            "xxxx-template.md",
        ] {
            assert!(
                is_boilerplate_adr_leaf(Path::new(skip)),
                "expected boilerplate skip for {skip}"
            );
        }

        for keep in [
            "0015-email-template.md",
            "0042-service-template.md",
            "0023-pr-template.md",
            "0001-adr-template.md",
            "0000-use-markdown-architectural-decision-records.md",
            "decision_records.md",
            "n0n0-template.md",
            "adr-template.txt",
            "adr.md",
        ] {
            assert!(
                !is_boilerplate_adr_leaf(Path::new(keep)),
                "must NOT skip real ADR or non-md file {keep}"
            );
        }

        // Fail-closed CORTEX frontmatter guard applies to new template stems too.
        assert!(is_skippable_non_adr_boilerplate(
            Path::new("template.md"),
            "---\nstatus: proposed\ndate: [YYYY-MM-DD]\n---\n# Template\n"
        ));
        assert!(!is_skippable_non_adr_boilerplate(
            Path::new("template.md"),
            "---\nuid: ADR-REAL-TEMPLATE\nepistemic_status: PROVISIONAL\n---\n# Real\n"
        ));
        assert!(!is_skippable_non_adr_boilerplate(
            Path::new("adr000-template.md"),
            "---\ntitle: Unclosed\n# Body\n"
        ));
    }
}
