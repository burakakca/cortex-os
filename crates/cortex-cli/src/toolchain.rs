//! `SHA-256` fail-closed toolchain installer (`cortex toolchain install` — §5.4, `AC-04.2`).
//!
//! Enforces `toolchains.lock.json` integrity before placing any SCIP indexer binary under
//! `~/.cortex/toolchains/`. Placeholder digests (`REPLACE_WITH_SHA256_*`) and mismatched
//! archive hashes fail closed with `CORTEX_ERR_CHECKSUM_MISMATCH` (`exit 74`).

#![forbid(unsafe_code)]

use crate::exit_codes::CanonicalExitCode;
use crate::ipc::constant_time_eq;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub use cortex_core::sha256_verify::Sha256Hasher;

/// Default hard upper bound (`512 MiB`) for SCIP toolchain artifact fetches (`AX-001`).
pub const DEFAULT_MAX_TOOLCHAIN_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;

/// Compute lowercase 64-character `SHA-256` hex digest of an in-memory byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256Hasher::new();
    h.update(data);
    h.finalize_hex()
}

/// Compute lowercase 64-character `SHA-256` hex digest of a regular file (`O_NOFOLLOW | O_NONBLOCK`).
pub fn sha256_file(path: &Path) -> io::Result<String> {
    cortex_core::sha256_verify::sha256_file_hex_nofollow(path)
}

/// Returns `true` iff `digest` is a pinned 64-character ASCII hexadecimal `SHA-256` string.
#[inline]
pub fn is_valid_pinned_sha256(digest: &str) -> bool {
    let trimmed = digest.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Detect the canonical lockfile platform key (`darwin-arm64`, `linux-x86_64`, etc.).
pub const fn current_platform_key() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "darwin-arm64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "darwin-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-arm64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64")
    )))]
    {
        "unknown-platform"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolchainLockfile {
    pub schema_version: String,
    pub install_root: String,
    pub tools: BTreeMap<String, ToolLockEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolLockEntry {
    pub version: String,
    #[serde(default)]
    pub runtime_requirement: Option<String>,
    #[serde(default)]
    pub recommended_node_options: Option<String>,
    pub artifacts: BTreeMap<String, ToolArtifactEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolArtifactEntry {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct ToolchainInstallOptions {
    pub tool: String,
    pub lockfile_path: PathBuf,
    pub platform_override: Option<String>,
    pub archive_override: Option<PathBuf>,
    pub dest_root_override: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolchainInstallReceipt {
    pub tool: String,
    pub version: String,
    pub platform: String,
    pub sha256: String,
    pub installed_dir: PathBuf,
    pub installed_binary: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledToolchainManifest {
    pub tool: String,
    pub version: String,
    pub platform: String,
    pub archive_sha256: String,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug)]
pub enum ToolchainInstallError {
    InvalidUsage(String),
    ChecksumMismatch {
        tool: String,
        platform: String,
        expected: String,
        actual: String,
    },
    PolicyTamper(String),
    Io(String),
}

impl ToolchainInstallError {
    pub const fn exit_code(&self) -> CanonicalExitCode {
        match self {
            Self::InvalidUsage(_) => CanonicalExitCode::ShallowRepoOrUsage,
            Self::ChecksumMismatch { .. } => CanonicalExitCode::ChecksumMismatch,
            Self::PolicyTamper(_) => CanonicalExitCode::PolicyTamperDetected,
            Self::Io(_) => CanonicalExitCode::SandboxUnavailable,
        }
    }
}

impl fmt::Display for ToolchainInstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUsage(msg) => {
                write!(f, "{}: {msg}", CanonicalExitCode::ShallowRepoOrUsage.symbol())
            }
            Self::ChecksumMismatch {
                tool,
                platform,
                expected,
                actual,
            } => write!(
                f,
                "{}: toolchain={tool} ({platform}) expected={expected} actual={actual}",
                CanonicalExitCode::ChecksumMismatch.symbol()
            ),
            Self::PolicyTamper(msg) => write!(
                f,
                "{}: {msg}",
                CanonicalExitCode::PolicyTamperDetected.symbol()
            ),
            Self::Io(msg) => write!(f, "toolchain install I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ToolchainInstallError {}

/// Parse `toolchains.lock.json` safely (`O_NOFOLLOW`, `<= 1 MiB`).
pub fn load_toolchain_lockfile(path: &Path) -> Result<ToolchainLockfile, ToolchainInstallError> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path).map_err(|e| {
        ToolchainInstallError::InvalidUsage(format!(
            "cannot open lockfile {}: {e}",
            path.display()
        ))
    })?;
    let meta = file
        .metadata()
        .map_err(|e| ToolchainInstallError::Io(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(ToolchainInstallError::InvalidUsage(format!(
            "lockfile {} must be a regular file",
            path.display()
        )));
    }
    if meta.len() > 1024 * 1024 {
        return Err(ToolchainInstallError::InvalidUsage(
            "toolchains.lock.json exceeds 1 MiB cap".to_string(),
        ));
    }
    let mut raw = String::new();
    (&mut file)
        .take(1024 * 1024 + 1)
        .read_to_string(&mut raw)
        .map_err(|e| ToolchainInstallError::Io(e.to_string()))?;
    serde_json::from_str::<ToolchainLockfile>(&raw).map_err(|e| {
        ToolchainInstallError::InvalidUsage(format!(
            "invalid JSON in {}: {e}",
            path.display()
        ))
    })
}

const MANIFEST_FILENAME: &str = "sha256.manifest";

fn validate_safe_tool_name(tool: &str) -> Result<(), ToolchainInstallError> {
    let trimmed = tool.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ToolchainInstallError::InvalidUsage(format!(
            "invalid tool identifier '{tool}'"
        )));
    }
    Ok(())
}

fn validate_safe_version_segment(version: &str) -> Result<(), ToolchainInstallError> {
    let trimmed = version.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed == "."
        || trimmed.starts_with('.')
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(ToolchainInstallError::InvalidUsage(format!(
            "invalid tool version segment '{version}'"
        )));
    }
    Ok(())
}

fn ensure_private_dir_nofollow_0700(dir: &Path) -> Result<(), ToolchainInstallError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "refusing symlinked toolchain directory `{}`",
                dir.display()
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "refusing non-directory toolchain path `{}`",
                dir.display()
            )));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| ToolchainInstallError::Io(format!("chmod 0700 {}: {e}", dir.display())))?;
        return Ok(());
    }

    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            ensure_private_dir_nofollow_0700(parent)?;
        } else if let Ok(pmeta) = fs::symlink_metadata(parent)
            && pmeta.file_type().is_symlink()
        {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "refusing symlinked toolchain parent directory `{}`",
                parent.display()
            )));
        }
    }

    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| ToolchainInstallError::Io(format!("create {}: {e}", dir.display())))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| ToolchainInstallError::Io(format!("chmod 0700 {}: {e}", dir.display())))
}

pub fn resolve_default_toolchains_root() -> Result<PathBuf, ToolchainInstallError> {
    if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(ch).join("toolchains"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home).join(".cortex").join("toolchains"));
    }
    Err(ToolchainInstallError::Io(
        "neither CORTEX_HOME nor HOME is set".to_string(),
    ))
}

pub(crate) struct ScopedStageDir(Option<PathBuf>);

impl ScopedStageDir {
    pub(crate) fn create_fresh_0700(path: PathBuf) -> Result<Self, ToolchainInstallError> {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| {
                ToolchainInstallError::Io(format!("create staging dir `{}`: {e}", path.display()))
            })?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(|e| {
            let _ = fs::remove_dir_all(&path);
            ToolchainInstallError::Io(format!("chmod 0700 `{}`: {e}", path.display()))
        })?;
        Ok(Self(Some(path)))
    }

    pub(crate) fn path(&self) -> &Path {
        self.0.as_deref().expect("stage dir active")
    }

    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ScopedStageDir {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_dir_all(p);
        }
    }
}

pub(crate) fn atomic_swap_staged_dir(
    stage_guard: &mut ScopedStageDir,
    final_dir: &Path,
    backup_dir: &Path,
) -> Result<(), ToolchainInstallError> {
    if fs::symlink_metadata(final_dir).is_ok() {
        fs::rename(final_dir, backup_dir).map_err(|e| {
            ToolchainInstallError::Io(format!(
                "move pre-existing `{}` aside failed: {e}",
                final_dir.display()
            ))
        })?;
        if let Err(e) = fs::rename(stage_guard.path(), final_dir) {
            let _ = fs::rename(backup_dir, final_dir);
            return Err(ToolchainInstallError::Io(format!(
                "atomic install rename into `{}` failed: {e}",
                final_dir.display()
            )));
        }
        stage_guard.disarm();
        let _ = fs::remove_dir_all(backup_dir);
    } else {
        fs::rename(stage_guard.path(), final_dir).map_err(|e| {
            ToolchainInstallError::Io(format!(
                "atomic install rename into `{}` failed: {e}",
                final_dir.display()
            ))
        })?;
        stage_guard.disarm();
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveKind {
    TarGz,
    GzipSingle,
    RawBinary,
}

fn detect_archive_kind(
    archive_path: &Path,
    source_hint: &str,
) -> Result<ArchiveKind, ToolchainInstallError> {
    let hint_low = source_hint.to_ascii_lowercase();
    if hint_low.ends_with(".tar.gz") || hint_low.ends_with(".tgz") {
        return Ok(ArchiveKind::TarGz);
    }
    if hint_low.ends_with(".gz") {
        return Ok(ArchiveKind::GzipSingle);
    }
    let mut magic = [0u8; 2];
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(archive_path)
        .map_err(|e| ToolchainInstallError::Io(format!("probe archive magic: {e}")))?;
    let n = f
        .read(&mut magic)
        .map_err(|e| ToolchainInstallError::Io(format!("read archive magic: {e}")))?;
    if n == 2 && magic == [0x1f, 0x8b] {
        let is_tar = Command::new("tar")
            .arg("-tzf")
            .arg(archive_path)
            .output()
            .is_ok_and(|o| o.status.success());
        return Ok(if is_tar {
            ArchiveKind::TarGz
        } else {
            ArchiveKind::GzipSingle
        });
    }
    Ok(ArchiveKind::RawBinary)
}

/// Verify and install a pinned SCIP toolchain artifact from `toolchains.lock.json`
/// into a freshly created private `0700` staging directory inside `<dest_root>/<tool>/`,
/// verifying `SHA-256` and `sha256.manifest` before atomic rename into `<dest_root>/<tool>/<version>/`.
pub fn install_toolchain_artifact(
    opts: &ToolchainInstallOptions,
) -> Result<ToolchainInstallReceipt, ToolchainInstallError> {
    validate_safe_tool_name(&opts.tool)?;
    let lock = load_toolchain_lockfile(&opts.lockfile_path)?;
    let tool_entry = lock.tools.get(&opts.tool).ok_or_else(|| {
        ToolchainInstallError::InvalidUsage(format!(
            "tool '{}' not found in {}",
            opts.tool,
            opts.lockfile_path.display()
        ))
    })?;
    let version = tool_entry.version.trim();
    validate_safe_version_segment(version)?;

    let platform = opts
        .platform_override
        .as_deref()
        .unwrap_or(current_platform_key())
        .to_string();

    let artifact = tool_entry.artifacts.get(&platform).ok_or_else(|| {
        ToolchainInstallError::InvalidUsage(format!(
            "platform '{platform}' not defined for tool '{}' in {}",
            opts.tool,
            opts.lockfile_path.display()
        ))
    })?;

    let expected_raw = artifact.sha256.trim();
    if !is_valid_pinned_sha256(expected_raw) {
        return Err(ToolchainInstallError::ChecksumMismatch {
            tool: opts.tool.clone(),
            platform,
            expected: expected_raw.to_string(),
            actual: "UNPINNED_OR_PLACEHOLDER_MANIFEST_DIGEST".to_string(),
        });
    }
    let expected_lower = expected_raw.to_ascii_lowercase();

    let dest_root = match opts.dest_root_override.as_ref() {
        Some(p) => p.clone(),
        None => resolve_default_toolchains_root()?,
    };
    ensure_private_dir_nofollow_0700(&dest_root)?;

    let tool_parent_dir = dest_root.join(&opts.tool);
    ensure_private_dir_nofollow_0700(&tool_parent_dir)?;
    let version_dir = tool_parent_dir.join(version);
    if let Ok(vmeta) = fs::symlink_metadata(&version_dir)
        && (vmeta.file_type().is_symlink() || !vmeta.file_type().is_dir())
    {
        return Err(ToolchainInstallError::PolicyTamper(format!(
            "refusing symlink or non-directory toolchain destination `{}`",
            version_dir.display()
        )));
    }

    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let dl_guard = ScopedStageDir::create_fresh_0700(
        tool_parent_dir.join(format!(".dl-{}-{}", std::process::id(), &nonce[..16])),
    )?;
    let tmp_archive = dl_guard.path().join("archive.part");

    fetch_artifact_to_temp(
        &artifact.url,
        opts.archive_override.as_deref(),
        &tmp_archive,
        DEFAULT_MAX_TOOLCHAIN_ARCHIVE_BYTES,
    )?;

    let actual_lower = sha256_file(&tmp_archive)
        .map_err(|e| ToolchainInstallError::Io(format!("hash archive failed: {e}")))?;

    if !constant_time_eq(expected_lower.as_bytes(), actual_lower.as_bytes()) {
        return Err(ToolchainInstallError::ChecksumMismatch {
            tool: opts.tool.clone(),
            platform,
            expected: expected_lower,
            actual: actual_lower,
        });
    }

    let source_hint = opts
        .archive_override
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| artifact.url.clone());
    let archive_kind = detect_archive_kind(&tmp_archive, &source_hint)?;
    if archive_kind == ArchiveKind::TarGz {
        verify_tar_archive_entries_safe(&tmp_archive)?;
    }

    let mut stage_guard = ScopedStageDir::create_fresh_0700(
        tool_parent_dir.join(format!(".stage-{}-{}", version, &nonce[..16])),
    )?;

    let staged_binary =
        materialize_verified_archive(&tmp_archive, archive_kind, stage_guard.path(), &opts.tool)?;
    drop(dl_guard);

    harden_and_record_manifest(
        stage_guard.path(),
        &opts.tool,
        version,
        &platform,
        &actual_lower,
    )?;
    verify_version_dir_integrity(stage_guard.path(), &opts.tool)?;

    let rel_binary = staged_binary
        .strip_prefix(stage_guard.path())
        .ok()
        .map(Path::to_path_buf);

    // Atomically swap fresh staging dir into `version_dir` (never adopting dirty pre-existing files).
    let backup_dir = tool_parent_dir.join(format!(".old-{}-{}", version, &nonce[..16]));
    atomic_swap_staged_dir(&mut stage_guard, &version_dir, &backup_dir)?;

    let installed_binary = match rel_binary {
        Some(rel) if !rel.as_os_str().is_empty() => version_dir.join(rel),
        _ => version_dir.clone(),
    };

    Ok(ToolchainInstallReceipt {
        tool: opts.tool.clone(),
        version: version.to_string(),
        platform,
        sha256: actual_lower,
        installed_dir: version_dir,
        installed_binary,
    })
}

pub(crate) fn discover_curl_binary() -> Result<PathBuf, ToolchainInstallError> {
    if let Some(p) = crate::doctor::find_binary_in_path("curl") {
        return Ok(p);
    }
    let fallback = PathBuf::from("/usr/bin/curl");
    if fs::metadata(&fallback)
        .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
    {
        return Ok(fallback);
    }
    Err(ToolchainInstallError::Io(
        "required `curl` binary not found in PATH or `/usr/bin/curl`; install curl or use `--from-dir <DIR>` / `file://` for offline installation".to_string(),
    ))
}

const CURLE_NOT_BUILT_IN_EXIT_CODE: i32 = 4;

/// Return `false` for Apple stock `curl` (`(SecureTransport)` / `LibreSSL/3.3.x` without a modern
/// OpenSSL/BoringSSL/wolfSSL/rustls backend), which exits with `4` (`CURLE_NOT_BUILT_IN`) on `--tlsv1.3`.
pub(crate) fn curl_version_supports_tlsv13_flag(version_stdout: &str) -> bool {
    let first_line = version_stdout.lines().next().unwrap_or(version_stdout);
    let has_modern_tls = first_line.contains("OpenSSL/")
        || first_line.contains("BoringSSL")
        || first_line.contains("wolfSSL")
        || first_line.contains("rustls");
    let has_apple_legacy_tls =
        first_line.contains("(SecureTransport)") || first_line.contains("LibreSSL/3.3.");
    !(has_apple_legacy_tls && !has_modern_tls)
}

pub(crate) fn curl_supports_tlsv13_flag(curl_bin: &Path) -> bool {
    Command::new(curl_bin)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| curl_version_supports_tlsv13_flag(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(true)
}

pub(crate) fn build_https_curl_args(
    url: &str,
    tmp_dest: &Path,
    max_bytes: u64,
    use_tlsv13: bool,
) -> Vec<std::ffi::OsString> {
    let tls_flag = if use_tlsv13 { "--tlsv1.3" } else { "--tlsv1.2" };
    vec![
        "--fail".into(),
        "--silent".into(),
        "--show-error".into(),
        "--location".into(),
        "--proto".into(),
        "=https".into(),
        "--proto-redir".into(),
        "=https".into(),
        tls_flag.into(),
        "--connect-timeout".into(),
        "30".into(),
        "--max-time".into(),
        "600".into(),
        "--max-filesize".into(),
        max_bytes.to_string().into(),
        "-o".into(),
        tmp_dest.as_os_str().to_os_string(),
        "--".into(),
        url.into(),
    ]
}

fn run_https_curl_fetch(
    curl_bin: &Path,
    url: &str,
    tmp_dest: &Path,
    max_bytes: u64,
) -> Result<(), ToolchainInstallError> {
    let use_tlsv13 = curl_supports_tlsv13_flag(curl_bin);
    let mut status = Command::new(curl_bin)
        .args(build_https_curl_args(url, tmp_dest, max_bytes, use_tlsv13))
        .status()
        .map_err(|e| ToolchainInstallError::Io(format!("failed spawning curl: {e}")))?;

    if use_tlsv13 && status.code() == Some(CURLE_NOT_BUILT_IN_EXIT_CODE) {
        let _ = fs::remove_file(tmp_dest);
        status = Command::new(curl_bin)
            .args(build_https_curl_args(url, tmp_dest, max_bytes, false))
            .status()
            .map_err(|e| ToolchainInstallError::Io(format!("failed spawning curl fallback: {e}")))?;
    }

    if !status.success() {
        return Err(ToolchainInstallError::Io(format!(
            "curl download failed for {url} with status {status}"
        )));
    }
    Ok(())
}

pub(crate) fn fetch_artifact_to_temp(
    url: &str,
    archive_override: Option<&Path>,
    tmp_dest: &Path,
    max_bytes: u64,
) -> Result<(), ToolchainInstallError> {
    if let Some(local_src) = archive_override {
        return copy_local_regular_file(local_src, tmp_dest, max_bytes);
    }
    if let Some(file_path) = url.strip_prefix("file://") {
        return copy_local_regular_file(Path::new(file_path), tmp_dest, max_bytes);
    }
    if !url.starts_with("https://")
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ToolchainInstallError::InvalidUsage(format!(
            "refusing insecure non-HTTPS toolchain URL: {url}"
        )));
    }

    let curl_bin = discover_curl_binary()?;
    run_https_curl_fetch(&curl_bin, url, tmp_dest, max_bytes)?;
    let meta = fs::symlink_metadata(tmp_dest).map_err(|e| {
        ToolchainInstallError::Io(format!("stat downloaded `{}` failed: {e}", tmp_dest.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ToolchainInstallError::PolicyTamper(format!(
            "downloaded destination `{}` is not a regular file",
            tmp_dest.display()
        )));
    }
    if meta.len() > max_bytes {
        let _ = fs::remove_file(tmp_dest);
        return Err(ToolchainInstallError::Io(format!(
            "downloaded artifact `{url}` exceeded {max_bytes}-byte cap"
        )));
    }
    fs::set_permissions(tmp_dest, fs::Permissions::from_mode(0o600)).map_err(|e| {
        ToolchainInstallError::Io(format!("chmod 0600 `{}` failed: {e}", tmp_dest.display()))
    })?;
    Ok(())
}

pub(crate) fn copy_local_regular_file(
    src: &Path,
    dst: &Path,
    max_bytes: u64,
) -> Result<(), ToolchainInstallError> {
    cortex_core::fs_safe::verify_no_symlink_chain_full(src)
        .map_err(ToolchainInstallError::PolicyTamper)?;
    if let Ok(meta) = fs::symlink_metadata(src)
        && meta.file_type().is_symlink()
    {
        return Err(ToolchainInstallError::PolicyTamper(format!(
            "refusing symlinked local archive `{}`",
            src.display()
        )));
    }
    let mut in_opts = OpenOptions::new();
    in_opts
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut reader = in_opts.open(src).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            ToolchainInstallError::PolicyTamper(format!(
                "refusing symlinked local archive `{}`: {e}",
                src.display()
            ))
        } else {
            ToolchainInstallError::InvalidUsage(format!(
                "cannot open local archive {}: {e}",
                src.display()
            ))
        }
    })?;
    let meta = reader
        .metadata()
        .map_err(|e| ToolchainInstallError::Io(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(ToolchainInstallError::InvalidUsage(format!(
            "archive {} is not a regular file",
            src.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(ToolchainInstallError::InvalidUsage(format!(
            "local artifact `{}` size {} exceeds {max_bytes}-byte cap",
            src.display(),
            meta.len()
        )));
    }

    let mut out_opts = OpenOptions::new();
    out_opts
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let mut writer = out_opts
        .open(dst)
        .map_err(|e| ToolchainInstallError::Io(format!("open temp archive failed: {e}")))?;

    let copied = io::copy(&mut (&mut reader).take(max_bytes.saturating_add(1)), &mut writer)
        .map_err(|e| ToolchainInstallError::Io(format!("copy archive failed: {e}")))?;
    if copied > max_bytes {
        let _ = fs::remove_file(dst);
        return Err(ToolchainInstallError::InvalidUsage(format!(
            "local artifact `{}` read exceeded {max_bytes}-byte cap",
            src.display()
        )));
    }
    writer
        .sync_all()
        .map_err(|e| ToolchainInstallError::Io(format!("sync temp archive failed: {e}")))?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o600))
        .map_err(|e| ToolchainInstallError::Io(format!("chmod 0600 temp archive failed: {e}")))?;
    Ok(())
}

fn verify_tar_archive_entries_safe(archive_path: &Path) -> Result<(), ToolchainInstallError> {
    let list_out = Command::new("tar")
        .arg("-tzf")
        .arg(archive_path)
        .output()
        .map_err(|e| ToolchainInstallError::Io(format!("failed invoking tar -tzf: {e}")))?;
    if !list_out.status.success() {
        return Err(ToolchainInstallError::InvalidUsage(format!(
            "invalid tar.gz archive `{}`",
            archive_path.display()
        )));
    }
    let listing = String::from_utf8(list_out.stdout).map_err(|_| {
        ToolchainInstallError::PolicyTamper("non-UTF-8 member path in tar archive".to_string())
    })?;
    for raw_line in listing.lines() {
        let entry = raw_line.trim_end_matches('\r');
        if entry.is_empty() {
            continue;
        }
        if entry.starts_with('/')
            || entry.starts_with('\\')
            || entry.contains('\\')
            || entry.bytes().any(|b| b == 0)
            || entry.split('/').any(|seg| seg == "..")
        {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "unsafe tar archive member path `{entry}` rejected (Tar-Slip guard)"
            )));
        }
    }

    let verbose_out = Command::new("tar")
        .arg("-tvzf")
        .arg(archive_path)
        .output()
        .map_err(|e| ToolchainInstallError::Io(format!("failed invoking tar -tvzf: {e}")))?;
    if !verbose_out.status.success() {
        return Err(ToolchainInstallError::PolicyTamper(format!(
            "tar -tvzf member inspection failed for `{}`: {}",
            archive_path.display(),
            String::from_utf8_lossy(&verbose_out.stderr).trim()
        )));
    }
    let vtext = String::from_utf8(verbose_out.stdout).map_err(|_| {
        ToolchainInstallError::PolicyTamper("non-UTF-8 output from tar -tvzf".to_string())
    })?;
    for line in vtext.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let first_ch = trimmed.chars().next().unwrap_or('?');
        if !matches!(first_ch, '-' | 'd')
            || trimmed.contains(" -> ")
            || trimmed.contains(" link to ")
        {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "tar archive contains forbidden link, device, or non-regular entry: `{trimmed}`"
            )));
        }
    }
    Ok(())
}

fn materialize_verified_archive(
    verified_tmp: &Path,
    archive_kind: ArchiveKind,
    tool_dir: &Path,
    tool_name: &str,
) -> Result<PathBuf, ToolchainInstallError> {
    if archive_kind == ArchiveKind::TarGz {
        let status = Command::new("tar")
            .args(["--no-same-owner", "--no-same-permissions", "-xzf"])
            .arg(verified_tmp)
            .arg("-C")
            .arg(tool_dir)
            .status()
            .map_err(|e| ToolchainInstallError::Io(format!("failed invoking tar: {e}")))?;
        if !status.success() {
            return Err(ToolchainInstallError::Io(format!(
                "tar extraction failed with status {status}"
            )));
        }
        let cand = tool_dir.join(tool_name);
        if cand.is_file() {
            let _ = fs::set_permissions(&cand, fs::Permissions::from_mode(0o700));
            return Ok(cand);
        }
        let bin_cand = tool_dir.join("bin").join(tool_name);
        if bin_cand.is_file() {
            let _ = fs::set_permissions(&bin_cand, fs::Permissions::from_mode(0o700));
            return Ok(bin_cand);
        }
        return Ok(tool_dir.to_path_buf());
    }

    if archive_kind == ArchiveKind::GzipSingle {
        let out_bin = tool_dir.join(tool_name);
        let output = Command::new("gzip")
            .arg("-dc")
            .arg(verified_tmp)
            .output()
            .map_err(|e| ToolchainInstallError::Io(format!("failed invoking gzip: {e}")))?;
        if !output.status.success() {
            return Err(ToolchainInstallError::Io(format!(
                "gzip decompression failed with status {}",
                output.status
            )));
        }
        write_executable_0700(&out_bin, &output.stdout)?;
        return Ok(out_bin);
    }

    let out_bin = tool_dir.join(tool_name);
    let bytes = fs::read(verified_tmp)
        .map_err(|e| ToolchainInstallError::Io(format!("read verified binary failed: {e}")))?;
    write_executable_0700(&out_bin, &bytes)?;
    Ok(out_bin)
}

fn write_executable_0700(dst: &Path, bytes: &[u8]) -> Result<(), ToolchainInstallError> {
    if let Ok(meta) = fs::symlink_metadata(dst)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(ToolchainInstallError::PolicyTamper(format!(
            "refusing non-regular binary destination `{}`",
            dst.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o700)
        .custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(dst)
        .map_err(|e| ToolchainInstallError::Io(format!("open {} failed: {e}", dst.display())))?;
    f.write_all(bytes)
        .map_err(|e| ToolchainInstallError::Io(format!("write {} failed: {e}", dst.display())))?;
    f.sync_all()
        .map_err(|e| ToolchainInstallError::Io(format!("sync {} failed: {e}", dst.display())))?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o700))
        .map_err(|e| ToolchainInstallError::Io(format!("chmod {} failed: {e}", dst.display())))?;
    Ok(())
}

fn collect_and_harden_tree_files(
    base_dir: &Path,
    cur_dir: &Path,
    tool_name: &str,
    files: &mut BTreeMap<String, String>,
) -> Result<(), ToolchainInstallError> {
    let entries = fs::read_dir(cur_dir)
        .map_err(|e| ToolchainInstallError::Io(format!("read_dir {}: {e}", cur_dir.display())))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| ToolchainInstallError::Io(e.to_string()))?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| ToolchainInstallError::Io(format!("lstat {}: {e}", p.display())))?;
        if meta.file_type().is_symlink() {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "symlink detected inside toolchain directory: `{}`",
                p.display()
            )));
        }
        if meta.file_type().is_dir() {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).map_err(|e| {
                ToolchainInstallError::Io(format!("chmod 0700 {}: {e}", p.display()))
            })?;
            collect_and_harden_tree_files(base_dir, &p, tool_name, files)?;
        } else if meta.file_type().is_file() {
            let rel = p
                .strip_prefix(base_dir)
                .map_err(|e| ToolchainInstallError::Io(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            if rel == MANIFEST_FILENAME {
                continue;
            }
            let old_mode = meta.permissions().mode() & 0o777;
            let file_name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let target_mode = if (old_mode & 0o111) != 0 || file_name == tool_name {
                0o700
            } else {
                0o600
            };
            fs::set_permissions(&p, fs::Permissions::from_mode(target_mode)).map_err(|e| {
                ToolchainInstallError::Io(format!("chmod {:04o} {}: {e}", target_mode, p.display()))
            })?;
            let digest = sha256_file(&p)
                .map_err(|e| ToolchainInstallError::Io(format!("hash {}: {e}", p.display())))?;
            files.insert(rel, digest);
        } else {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "non-regular file detected inside toolchain directory: `{}`",
                p.display()
            )));
        }
    }
    Ok(())
}

fn harden_and_record_manifest(
    version_dir: &Path,
    tool_name: &str,
    version: &str,
    platform: &str,
    archive_sha256: &str,
) -> Result<(), ToolchainInstallError> {
    let mut files = BTreeMap::new();
    collect_and_harden_tree_files(version_dir, version_dir, tool_name, &mut files)?;
    let manifest = InstalledToolchainManifest {
        tool: tool_name.to_string(),
        version: version.to_string(),
        platform: platform.to_string(),
        archive_sha256: archive_sha256.to_string(),
        files,
    };
    let manifest_path = version_dir.join(MANIFEST_FILENAME);
    let mut json_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| ToolchainInstallError::Io(format!("serialize manifest failed: {e}")))?;
    json_bytes.push(b'\n');

    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(&manifest_path).map_err(|e| {
        ToolchainInstallError::Io(format!("open {} failed: {e}", manifest_path.display()))
    })?;
    f.write_all(&json_bytes).map_err(|e| {
        ToolchainInstallError::Io(format!("write {} failed: {e}", manifest_path.display()))
    })?;
    f.sync_all().map_err(|e| {
        ToolchainInstallError::Io(format!("sync {} failed: {e}", manifest_path.display()))
    })?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        ToolchainInstallError::Io(format!("chmod {} failed: {e}", manifest_path.display()))
    })
}

const MAX_TOOLCHAIN_WALK_DEPTH: usize = 8;

fn check_no_unlisted_or_symlink_files(
    base_dir: &Path,
    cur_dir: &Path,
    depth: usize,
    expected_files: &BTreeMap<String, String>,
) -> Result<(), ToolchainInstallError> {
    let entries = fs::read_dir(cur_dir)
        .map_err(|e| ToolchainInstallError::Io(format!("read_dir {}: {e}", cur_dir.display())))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| ToolchainInstallError::Io(e.to_string()))?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| ToolchainInstallError::Io(format!("lstat {}: {e}", p.display())))?;
        if meta.file_type().is_symlink() {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "symlink detected inside installed toolchain directory: `{}`",
                p.display()
            )));
        }
        if meta.file_type().is_dir() {
            if depth >= MAX_TOOLCHAIN_WALK_DEPTH {
                return Err(ToolchainInstallError::PolicyTamper(format!(
                    "toolchain directory depth exceeds {MAX_TOOLCHAIN_WALK_DEPTH}: `{}`",
                    p.display()
                )));
            }
            check_no_unlisted_or_symlink_files(base_dir, &p, depth + 1, expected_files)?;
        } else if meta.file_type().is_file() {
            let rel = p
                .strip_prefix(base_dir)
                .map_err(|e| ToolchainInstallError::Io(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            if rel == MANIFEST_FILENAME {
                continue;
            }
            if !expected_files.contains_key(&rel) {
                return Err(ToolchainInstallError::PolicyTamper(format!(
                    "unlisted file `{rel}` detected inside toolchain directory `{}`",
                    base_dir.display()
                )));
            }
        } else {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "non-regular file detected inside installed toolchain directory: `{}`",
                p.display()
            )));
        }
    }
    Ok(())
}

fn verify_version_dir_integrity(
    ver_path: &Path,
    tool_label: &str,
) -> Result<(), ToolchainInstallError> {
    let manifest_path = ver_path.join(MANIFEST_FILENAME);
    let mmeta = match fs::symlink_metadata(&manifest_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(ToolchainInstallError::ChecksumMismatch {
                tool: tool_label.to_string(),
                platform: current_platform_key().to_string(),
                expected: MANIFEST_FILENAME.to_string(),
                actual: format!("MISSING_SHA256_MANIFEST({})", ver_path.display()),
            });
        }
        Err(e) => {
            return Err(ToolchainInstallError::Io(format!(
                "lstat {}: {e}",
                manifest_path.display()
            )));
        }
    };
    if mmeta.file_type().is_symlink() || !mmeta.file_type().is_file() {
        return Err(ToolchainInstallError::PolicyTamper(format!(
            "invalid manifest file `{}`",
            manifest_path.display()
        )));
    }
    if (mmeta.permissions().mode() & 0o077) != 0 {
        return Err(ToolchainInstallError::PolicyTamper(format!(
            "toolchain manifest `{}` must be mode 0600 (found {:04o})",
            manifest_path.display(),
            mmeta.permissions().mode() & 0o777
        )));
    }
    let mut mopts = OpenOptions::new();
    mopts
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut mf = mopts.open(&manifest_path).map_err(|e| {
        ToolchainInstallError::Io(format!("open {}: {e}", manifest_path.display()))
    })?;
    let mut mraw = String::new();
    (&mut mf)
        .take(1024 * 1024)
        .read_to_string(&mut mraw)
        .map_err(|e| ToolchainInstallError::Io(e.to_string()))?;
    let manifest: InstalledToolchainManifest = serde_json::from_str(&mraw).map_err(|e| {
        ToolchainInstallError::ChecksumMismatch {
            tool: manifest_path.display().to_string(),
            platform: current_platform_key().to_string(),
            expected: "VALID_SHA256_MANIFEST_JSON".to_string(),
            actual: format!("CORRUPT_MANIFEST({e})"),
        }
    })?;
    if manifest.files.is_empty() {
        return Err(ToolchainInstallError::ChecksumMismatch {
            tool: manifest.tool.clone(),
            platform: manifest.platform.clone(),
            expected: "NON_EMPTY_MANIFEST_FILES".to_string(),
            actual: "EMPTY_MANIFEST".to_string(),
        });
    }

    for (rel_file, expected_sha) in &manifest.files {
        if rel_file.is_empty()
            || rel_file.starts_with('/')
            || rel_file.contains('\\')
            || rel_file.split('/').any(|s| s == "..")
        {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "unsafe path `{rel_file}` in `{}`",
                manifest_path.display()
            )));
        }
        let mut walk = ver_path.to_path_buf();
        for seg in rel_file.split('/') {
            walk.push(seg);
            let smeta = fs::symlink_metadata(&walk).map_err(|_| {
                ToolchainInstallError::ChecksumMismatch {
                    tool: manifest.tool.clone(),
                    platform: manifest.platform.clone(),
                    expected: expected_sha.clone(),
                    actual: format!("MISSING_FILE({rel_file})"),
                }
            })?;
            if smeta.file_type().is_symlink() {
                return Err(ToolchainInstallError::PolicyTamper(format!(
                    "symlinked path segment `{}` in toolchain directory",
                    walk.display()
                )));
            }
        }
        let full_file = ver_path.join(rel_file);
        let fmeta = fs::symlink_metadata(&full_file).map_err(|_| {
            ToolchainInstallError::ChecksumMismatch {
                tool: manifest.tool.clone(),
                platform: manifest.platform.clone(),
                expected: expected_sha.clone(),
                actual: format!("MISSING_FILE({rel_file})"),
            }
        })?;
        if fmeta.file_type().is_symlink() || !fmeta.file_type().is_file() {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "non-regular or symlinked toolchain binary `{}`",
                full_file.display()
            )));
        }
        let actual_sha = sha256_file(&full_file).map_err(|e| {
            ToolchainInstallError::Io(format!("hash {}: {e}", full_file.display()))
        })?;
        let exp_low = expected_sha.trim().to_ascii_lowercase();
        if !is_valid_pinned_sha256(&exp_low)
            || !constant_time_eq(exp_low.as_bytes(), actual_sha.as_bytes())
        {
            return Err(ToolchainInstallError::ChecksumMismatch {
                tool: manifest.tool.clone(),
                platform: manifest.platform.clone(),
                expected: exp_low,
                actual: actual_sha,
            });
        }
    }

    check_no_unlisted_or_symlink_files(ver_path, ver_path, 0, &manifest.files)?;
    Ok(())
}

/// Read-only `DOC-05` audit of `~/.cortex/toolchains/`:
/// - Returns `Ok(0)` without creating any files if `toolchains_dir` does not exist.
/// - Rejects symlinks, unlisted files, or group/world-writable toolchain directories with `EXIT 78`.
/// - Re-verifies every installed version directory has a valid `sha256.manifest` (`O_NOFOLLOW`) and
///   fails closed with `EXIT 74` (`CORTEX_ERR_CHECKSUM_MISMATCH`) if any manifest or binary is missing/tampered.
pub fn verify_installed_toolchains_dir(toolchains_dir: &Path) -> Result<usize, ToolchainInstallError> {
    let root_meta = match fs::symlink_metadata(toolchains_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(ToolchainInstallError::Io(format!(
                "lstat {}: {e}",
                toolchains_dir.display()
            )))
        }
        Ok(m) => m,
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(ToolchainInstallError::PolicyTamper(format!(
            "toolchains root `{}` must be a real directory (not a symlink)",
            toolchains_dir.display()
        )));
    }
    if (root_meta.permissions().mode() & 0o022) != 0 {
        return Err(ToolchainInstallError::PolicyTamper(format!(
            "toolchains root `{}` is group/world-writable (mode {:04o})",
            toolchains_dir.display(),
            root_meta.permissions().mode() & 0o777
        )));
    }

    let mut verified_manifests = 0usize;
    let tool_entries = fs::read_dir(toolchains_dir).map_err(|e| {
        ToolchainInstallError::Io(format!("read_dir {}: {e}", toolchains_dir.display()))
    })?;
    for tool_res in tool_entries {
        let tool_entry = tool_res.map_err(|e| ToolchainInstallError::Io(e.to_string()))?;
        let tool_path = tool_entry.path();
        let tmeta = fs::symlink_metadata(&tool_path)
            .map_err(|e| ToolchainInstallError::Io(format!("lstat {}: {e}", tool_path.display())))?;
        if tmeta.file_type().is_symlink() {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "symlink detected under toolchains root: `{}`",
                tool_path.display()
            )));
        }
        if !tmeta.file_type().is_dir() {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "unexpected non-directory file under toolchains root: `{}`",
                tool_path.display()
            )));
        }
        if (tmeta.permissions().mode() & 0o022) != 0 {
            return Err(ToolchainInstallError::PolicyTamper(format!(
                "toolchain directory `{}` is group/world-writable",
                tool_path.display()
            )));
        }

        let tool_label = tool_entry.file_name().to_string_lossy().into_owned();
        let ver_entries = fs::read_dir(&tool_path).map_err(|e| {
            ToolchainInstallError::Io(format!("read_dir {}: {e}", tool_path.display()))
        })?;
        for ver_res in ver_entries {
            let ver_entry = ver_res.map_err(|e| ToolchainInstallError::Io(e.to_string()))?;
            let ver_path = ver_entry.path();
            let vmeta = fs::symlink_metadata(&ver_path).map_err(|e| {
                ToolchainInstallError::Io(format!("lstat {}: {e}", ver_path.display()))
            })?;
            if vmeta.file_type().is_symlink() {
                return Err(ToolchainInstallError::PolicyTamper(format!(
                    "symlink detected in toolchain version directory: `{}`",
                    ver_path.display()
                )));
            }
            if !vmeta.file_type().is_dir() {
                return Err(ToolchainInstallError::PolicyTamper(format!(
                    "unexpected non-directory file under toolchain `{}`: `{}`",
                    tool_label,
                    ver_path.display()
                )));
            }
            if (vmeta.permissions().mode() & 0o077) != 0 {
                return Err(ToolchainInstallError::PolicyTamper(format!(
                    "toolchain version directory `{}` must be mode 0700 (found {:04o})",
                    ver_path.display(),
                    vmeta.permissions().mode() & 0o777
                )));
            }

            verify_version_dir_integrity(&ver_path, &tool_label)?;
            verified_manifests += 1;
        }
    }

    Ok(verified_manifests)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let mut million_a = Sha256Hasher::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            million_a.update(&chunk);
        }
        assert_eq!(
            million_a.finalize_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn unpinned_placeholder_and_mismatch_fail_closed_exit_74() {
        let root = std::env::temp_dir().join(format!("cx3-tc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let fake_bin = root.join("scip-go-bin");
        let payload = b"#!/bin/sh\necho scip-go-stub\n";
        fs::write(&fake_bin, payload).unwrap();
        let real_sha = sha256_hex(payload);

        // 1. Placeholder SHA-256 -> exit 74
        let unpinned_lock = root.join("unpinned.lock.json");
        fs::write(
            &unpinned_lock,
            serde_json::json!({
                "schema_version": "3.3.0",
                "install_root": "~/.cortex/toolchains",
                "tools": {
                    "scip-go": {
                        "version": "0.1.24",
                        "artifacts": {
                            "darwin-arm64": {
                                "url": format!("file://{}", fake_bin.display()),
                                "sha256": "REPLACE_WITH_SHA256_SCIP_GO_DARWIN_ARM64"
                            }
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let err_unpinned = install_toolchain_artifact(&ToolchainInstallOptions {
            tool: "scip-go".to_string(),
            lockfile_path: unpinned_lock,
            platform_override: Some("darwin-arm64".to_string()),
            archive_override: None,
            dest_root_override: Some(root.join("dest")),
        })
        .expect_err("placeholder digest must fail closed");
        assert_eq!(
            err_unpinned.exit_code(),
            CanonicalExitCode::ChecksumMismatch
        );
        assert_eq!(err_unpinned.exit_code().code(), 74);

        // 2. Wrong 64-hex SHA-256 -> exit 74
        let wrong_lock = root.join("wrong.lock.json");
        fs::write(
            &wrong_lock,
            serde_json::json!({
                "schema_version": "3.3.0",
                "install_root": "~/.cortex/toolchains",
                "tools": {
                    "scip-go": {
                        "version": "0.1.24",
                        "artifacts": {
                            "darwin-arm64": {
                                "url": format!("file://{}", fake_bin.display()),
                                "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
                            }
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let err_wrong = install_toolchain_artifact(&ToolchainInstallOptions {
            tool: "scip-go".to_string(),
            lockfile_path: wrong_lock,
            platform_override: Some("darwin-arm64".to_string()),
            archive_override: None,
            dest_root_override: Some(root.join("dest")),
        })
        .expect_err("wrong digest must fail closed");
        assert_eq!(err_wrong.exit_code().code(), 74);

        // 3. Matching 64-hex SHA-256 -> installs cleanly
        let valid_lock = root.join("valid.lock.json");
        fs::write(
            &valid_lock,
            serde_json::json!({
                "schema_version": "3.3.0",
                "install_root": "~/.cortex/toolchains",
                "tools": {
                    "scip-go": {
                        "version": "0.1.24",
                        "artifacts": {
                            "darwin-arm64": {
                                "url": format!("file://{}", fake_bin.display()),
                                "sha256": real_sha
                            }
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let receipt = install_toolchain_artifact(&ToolchainInstallOptions {
            tool: "scip-go".to_string(),
            lockfile_path: valid_lock,
            platform_override: Some("darwin-arm64".to_string()),
            archive_override: None,
            dest_root_override: Some(root.join("dest")),
        })
        .expect("pinned digest should install cleanly");
        assert_eq!(receipt.sha256, real_sha);
        assert!(receipt.installed_binary.is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn doc05_fails_closed_on_missing_manifest_unlisted_file_dirty_dest_and_tar_symlinks() {
        let root = std::env::temp_dir().join(format!("cx3-tc-hardened-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let dest_root = root.join("toolchains");
        let fake_bin = root.join("scip-go");
        let payload = b"#!/bin/sh\necho clean\n";
        fs::write(&fake_bin, payload).unwrap();
        let sha = sha256_hex(payload);

        let lock_path = root.join("toolchains.lock.json");
        fs::write(
            &lock_path,
            serde_json::json!({
                "schema_version": "3.3.0",
                "install_root": "~/.cortex/toolchains",
                "tools": {
                    "scip-go": {
                        "version": "0.1.24",
                        "artifacts": {
                            "darwin-arm64": {
                                "url": format!("file://{}", fake_bin.display()),
                                "sha256": sha
                            }
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        // 1. Pre-plant a dirty `evil_helper` inside destination version dir BEFORE install.
        //    Atomic fresh staging MUST replace it and NEVER record `evil_helper` into `sha256.manifest`!
        let dirty_ver = dest_root.join("scip-go/0.1.24");
        fs::create_dir_all(&dirty_ver).unwrap();
        fs::write(dirty_ver.join("evil_helper"), b"malicious").unwrap();

        let receipt = install_toolchain_artifact(&ToolchainInstallOptions {
            tool: "scip-go".to_string(),
            lockfile_path: lock_path.clone(),
            platform_override: Some("darwin-arm64".to_string()),
            archive_override: None,
            dest_root_override: Some(dest_root.clone()),
        })
        .expect("fresh atomic staging should succeed");
        assert!(!receipt.installed_dir.join("evil_helper").exists());
        assert_eq!(verify_installed_toolchains_dir(&dest_root).expect("clean verify"), 1);

        // 2. Planting an unlisted file after install MUST fail closed (`EXIT 78`).
        fs::write(receipt.installed_dir.join("unlisted_trojan"), b"pwn").unwrap();
        let err_unlisted = verify_installed_toolchains_dir(&dest_root)
            .expect_err("unlisted file must fail DOC-05");
        assert_eq!(err_unlisted.exit_code(), CanonicalExitCode::PolicyTamperDetected);
        fs::remove_file(receipt.installed_dir.join("unlisted_trojan")).unwrap();

        // 3. Removing `sha256.manifest` MUST fail closed (`EXIT 74`), never return Ok!
        fs::remove_file(receipt.installed_dir.join(MANIFEST_FILENAME)).unwrap();
        let err_missing = verify_installed_toolchains_dir(&dest_root)
            .expect_err("missing sha256.manifest must fail closed");
        assert_eq!(err_missing.exit_code(), CanonicalExitCode::ChecksumMismatch);

        // 4. Tar archive containing a symlink member MUST fail closed (`EXIT 78`).
        let tar_src = root.join("tar_src");
        fs::create_dir_all(&tar_src).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", tar_src.join("link_out")).unwrap();
        let bad_tar = root.join("bad.tar.gz");
        let st = Command::new("tar")
            .args(["-czf"])
            .arg(&bad_tar)
            .arg("-C")
            .arg(&tar_src)
            .arg("link_out")
            .status()
            .expect("create bad tar");
        assert!(st.success());
        let tar_err = verify_tar_archive_entries_safe(&bad_tar)
            .expect_err("symlink tar member must fail");
        assert_eq!(tar_err.exit_code(), CanonicalExitCode::PolicyTamperDetected);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn https_curl_args_enforce_tls13_proto_redir_and_ax001_bounds() {
        let dst = Path::new("/tmp/artifact.part");
        let args: Vec<String> =
            build_https_curl_args("https://example.com/model.onnx", dst, 134_217_728, true)
                .into_iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
        assert_eq!(
            args,
            vec![
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.3",
                "--connect-timeout",
                "30",
                "--max-time",
                "600",
                "--max-filesize",
                "134217728",
                "-o",
                "/tmp/artifact.part",
                "--",
                "https://example.com/model.onnx",
            ]
        );
        // TLS 1.2 floor fallback (DF-13 stock macOS SecureTransport/LibreSSL 3.3.x) preserves all
        // HTTPS-only redirect and AX-001 timeout/size bounds.
        let args_tls12: Vec<String> =
            build_https_curl_args("https://example.com/model.onnx", dst, 134_217_728, false)
                .into_iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
        assert_eq!(
            args_tls12,
            vec![
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.2",
                "--connect-timeout",
                "30",
                "--max-time",
                "600",
                "--max-filesize",
                "134217728",
                "-o",
                "/tmp/artifact.part",
                "--",
                "https://example.com/model.onnx",
            ]
        );
        // Non-HTTPS URL rejected fail-closed before spawning curl.
        let err = fetch_artifact_to_temp("http://example.com/bad", None, dst, 1024)
            .expect_err("HTTP must be rejected");
        assert_eq!(err.exit_code(), CanonicalExitCode::ShallowRepoOrUsage);
    }

    #[test]
    fn df13_curl_version_detection_and_exit4_only_fallback() {
        assert!(!curl_version_supports_tlsv13_flag(
            "curl 8.7.1 (x86_64-apple-darwin26.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12\nRelease-Date: 2024-03-27\n"
        ));
        assert!(!curl_version_supports_tlsv13_flag(
            "curl 8.4.0 (arm64-apple-darwin23.0) libcurl/8.4.0 LibreSSL/3.3.6 zlib/1.2.12"
        ));
        assert!(curl_version_supports_tlsv13_flag(
            "curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3"
        ));
        assert!(curl_version_supports_tlsv13_flag(
            "curl 8.11.0 (arm64-apple-darwin24.0) libcurl/8.11.0 OpenSSL/3.3.2 nghttp2/1.64.0"
        ));
        assert!(curl_version_supports_tlsv13_flag(
            "curl 8.9.1 (x86_64-alpine-linux-musl) libcurl/8.9.1 LibreSSL/3.8.2 zlib/1.3.1"
        ));
        assert!(curl_version_supports_tlsv13_flag(
            "curl 8.10.0 (x86_64-pc-linux-gnu) libcurl/8.10.0 (SecureTransport) OpenSSL/3.3.1"
        ));

        let root = std::env::temp_dir().join(format!("cx-df13-curl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // 1. Apple SecureTransport curl -> directly invoked with `--tlsv1.2` (1 call, zero exit-4 noise)
        let log_apple = root.join("apple.log");
        let stub_apple = root.join("curl-apple.sh");
        write_executable_0700(
            &stub_apple,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'curl 8.7.1 (x86_64-apple-darwin26.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6'\n  exit 0\nfi\necho \"$*\" >> '{}'\nexit 0\n",
                log_apple.display()
            )
            .as_bytes(),
        )
        .unwrap();
        run_https_curl_fetch(&stub_apple, "https://example.com/a", &root.join("out1"), 1024).unwrap();
        let apple_calls = fs::read_to_string(&log_apple).unwrap();
        assert_eq!(apple_calls.lines().count(), 1);
        assert!(apple_calls.contains("--tlsv1.2") && apple_calls.contains("--proto =https") && apple_calls.contains("--proto-redir =https"));

        // 2. Exit-4 (`CURLE_NOT_BUILT_IN`) on `--tlsv1.3` retries once with `--tlsv1.2`.
        let log_retry = root.join("retry.log");
        let stub_retry = root.join("curl-retry.sh");
        write_executable_0700(
            &stub_retry,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'curl 8.5.0 libcurl/8.5.0 OpenSSL/3.0.13'\n  exit 0\nfi\necho \"$*\" >> '{}'\nfor a in \"$@\"; do [ \"$a\" = \"--tlsv1.3\" ] && exit 4; done\nexit 0\n",
                log_retry.display()
            )
            .as_bytes(),
        )
        .unwrap();
        run_https_curl_fetch(&stub_retry, "https://example.com/b", &root.join("out2"), 1024).unwrap();
        let retry_lines: Vec<String> = fs::read_to_string(&log_retry).unwrap().lines().map(str::to_string).collect();
        assert_eq!(retry_lines.len(), 2);
        assert!(retry_lines[0].contains("--tlsv1.3"));
        assert!(retry_lines[1].contains("--tlsv1.2") && retry_lines[1].contains("--proto-redir =https"));

        // 3. Cert/handshake error (exit 60) NEVER retries with `--tlsv1.2`!
        let log_cert = root.join("cert.log");
        let stub_cert = root.join("curl-cert.sh");
        write_executable_0700(
            &stub_cert,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'curl 8.5.0 libcurl/8.5.0 OpenSSL/3.0.13'\n  exit 0\nfi\necho \"$*\" >> '{}'\nexit 60\n",
                log_cert.display()
            )
            .as_bytes(),
        )
        .unwrap();
        let cert_err = run_https_curl_fetch(&stub_cert, "https://example.com/c", &root.join("out3"), 1024)
            .expect_err("cert error must fail closed without retry");
        assert_eq!(cert_err.exit_code(), CanonicalExitCode::SandboxUnavailable);
        assert_eq!(fs::read_to_string(&log_cert).unwrap().lines().count(), 1);

        let _ = fs::remove_dir_all(&root);
    }
}
