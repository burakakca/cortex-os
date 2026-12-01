//! Shared `SHA-256` verification, fail-closed `ToolchainInstallError`, atomic `0700` staging,
//! and hardened HTTPS / offline artifact fetch helpers for pinned neural model installation
//! (`cortex toolchain install`, `ADR-0007`, `ADR-0012`).

#![forbid(unsafe_code)]

use crate::exit_codes::CanonicalExitCode;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub use cortex_core::sha256_verify::Sha256Hasher;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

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
