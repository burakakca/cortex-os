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

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0_256: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming FIPS 180-4 SHA-256 hasher (pure safe Rust, zero external C/C++ dependencies).
#[derive(Clone)]
pub struct Sha256Hasher {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    pub const fn new() -> Self {
        Self {
            state: H0_256,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            compress_block(&mut self.state, &block);
            self.buf_len = 0;
            data = &data[need..];
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            compress_block(&mut self.state, &block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            compress_block(&mut self.state, &block);
            self.buf_len = 0;
        }

        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let final_block = self.buf;
        compress_block(&mut self.state, &final_block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        encode_lower_hex(&self.finalize())
    }
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        let off = i * 4;
        w[i] = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K256[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute lowercase 64-character `SHA-256` hex digest of an in-memory byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256Hasher::new();
    h.update(data);
    h.finalize_hex()
}

/// Compute lowercase 64-character `SHA-256` hex digest of a regular file (`O_NOFOLLOW | O_NONBLOCK`).
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to hash non-regular file: {}", path.display()),
        ));
    }

    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize_hex())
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

#[derive(Debug)]
pub enum ToolchainInstallError {
    InvalidUsage(String),
    ChecksumMismatch {
        tool: String,
        platform: String,
        expected: String,
        actual: String,
    },
    Io(String),
}

impl ToolchainInstallError {
    pub const fn exit_code(&self) -> CanonicalExitCode {
        match self {
            Self::InvalidUsage(_) => CanonicalExitCode::ShallowRepoOrUsage,
            Self::ChecksumMismatch { .. } => CanonicalExitCode::ChecksumMismatch,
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

fn validate_safe_tool_name(tool: &str) -> Result<(), ToolchainInstallError> {
    let trimmed = tool.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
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

fn resolve_default_toolchains_root() -> Result<PathBuf, ToolchainInstallError> {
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

/// Verify and install a pinned SCIP toolchain artifact from `toolchains.lock.json`.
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
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dest_root)
        .map_err(|e| ToolchainInstallError::Io(format!("create {}: {e}", dest_root.display())))?;

    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let tmp_archive = std::env::temp_dir().join(format!("cortex-tc-{}-{}.part", opts.tool, &nonce[..12]));

    let fetch_res = fetch_artifact_to_temp(&artifact.url, opts.archive_override.as_deref(), &tmp_archive);
    if let Err(err) = fetch_res {
        let _ = fs::remove_file(&tmp_archive);
        return Err(err);
    }

    let actual_lower = match sha256_file(&tmp_archive) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&tmp_archive);
            return Err(ToolchainInstallError::Io(format!("hash archive failed: {e}")));
        }
    };

    if !constant_time_eq(expected_lower.as_bytes(), actual_lower.as_bytes()) {
        let _ = fs::remove_file(&tmp_archive);
        return Err(ToolchainInstallError::ChecksumMismatch {
            tool: opts.tool.clone(),
            platform,
            expected: expected_lower,
            actual: actual_lower,
        });
    }

    let tool_dir = dest_root.join(&opts.tool);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&tool_dir)
        .map_err(|e| ToolchainInstallError::Io(format!("create {}: {e}", tool_dir.display())))?;

    let source_hint = opts
        .archive_override
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| artifact.url.clone());

    let installed_binary = materialize_verified_archive(&tmp_archive, &source_hint, &tool_dir, &opts.tool);
    let _ = fs::remove_file(&tmp_archive);
    let installed_binary = installed_binary?;

    Ok(ToolchainInstallReceipt {
        tool: opts.tool.clone(),
        version: tool_entry.version.clone(),
        platform,
        sha256: actual_lower,
        installed_dir: tool_dir,
        installed_binary,
    })
}

fn fetch_artifact_to_temp(
    url: &str,
    archive_override: Option<&Path>,
    tmp_dest: &Path,
) -> Result<(), ToolchainInstallError> {
    if let Some(local_src) = archive_override {
        return copy_local_regular_file(local_src, tmp_dest);
    }
    if let Some(file_path) = url.strip_prefix("file://") {
        return copy_local_regular_file(Path::new(file_path), tmp_dest);
    }
    if !url.starts_with("https://") {
        return Err(ToolchainInstallError::InvalidUsage(format!(
            "refusing insecure non-HTTPS toolchain URL: {url}"
        )));
    }

    let status = Command::new("/usr/bin/curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.3",
            url,
            "-o",
        ])
        .arg(tmp_dest)
        .status()
        .map_err(|e| ToolchainInstallError::Io(format!("failed spawning curl: {e}")))?;

    if !status.success() {
        return Err(ToolchainInstallError::Io(format!(
            "curl download failed for {url} with status {status}"
        )));
    }
    Ok(())
}

fn copy_local_regular_file(src: &Path, dst: &Path) -> Result<(), ToolchainInstallError> {
    let mut in_opts = OpenOptions::new();
    in_opts
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut reader = in_opts.open(src).map_err(|e| {
        ToolchainInstallError::InvalidUsage(format!(
            "cannot open local archive {}: {e}",
            src.display()
        ))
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

    io::copy(&mut reader, &mut writer)
        .map_err(|e| ToolchainInstallError::Io(format!("copy archive failed: {e}")))?;
    writer
        .sync_all()
        .map_err(|e| ToolchainInstallError::Io(format!("sync temp archive failed: {e}")))?;
    Ok(())
}

fn materialize_verified_archive(
    verified_tmp: &Path,
    source_hint: &str,
    tool_dir: &Path,
    tool_name: &str,
) -> Result<PathBuf, ToolchainInstallError> {
    if source_hint.ends_with(".tar.gz") || source_hint.ends_with(".tgz") {
        let status = Command::new("tar")
            .arg("-xzf")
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
            let _ = fs::set_permissions(&cand, fs::Permissions::from_mode(0o755));
            return Ok(cand);
        }
        return Ok(tool_dir.to_path_buf());
    }

    if source_hint.ends_with(".gz") {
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
        write_executable_0755(&out_bin, &output.stdout)?;
        return Ok(out_bin);
    }

    let out_bin = tool_dir.join(tool_name);
    let bytes = fs::read(verified_tmp)
        .map_err(|e| ToolchainInstallError::Io(format!("read verified binary failed: {e}")))?;
    write_executable_0755(&out_bin, &bytes)?;
    Ok(out_bin)
}

fn write_executable_0755(dst: &Path, bytes: &[u8]) -> Result<(), ToolchainInstallError> {
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o755)
        .custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(dst)
        .map_err(|e| ToolchainInstallError::Io(format!("open {} failed: {e}", dst.display())))?;
    f.write_all(bytes)
        .map_err(|e| ToolchainInstallError::Io(format!("write {} failed: {e}", dst.display())))?;
    f.sync_all()
        .map_err(|e| ToolchainInstallError::Io(format!("sync {} failed: {e}", dst.display())))?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o755))
        .map_err(|e| ToolchainInstallError::Io(format!("chmod {} failed: {e}", dst.display())))?;
    Ok(())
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
}
