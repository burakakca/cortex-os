//! Pure-Rust FIPS 180-4 hardware-accelerated streaming `SHA-256` verifier (`sha2 0.11`,
//! `default-features = false`, zero C/gas FFI) with `O_NOFOLLOW | O_NONBLOCK` regular-file
//! enforcement and single-pass zero-TOCTOU verified file loading (`ADR-0006` §1, `ADR-0007`,
//! `ADR-20261226-5F1F4E`).

#![forbid(unsafe_code)]

use crate::ipc_auth::constant_time_eq;
use sha2::Digest;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

const SHA256_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Pure-Rust hardware-accelerated streaming FIPS 180-4 `SHA-256` hasher (`O(1)` stack memory,
/// zero `unsafe` in workspace crates, automatic `core::arch` SHA-NI / ARMv8 `vsha256*` dispatch
/// with portable scalar fallback).
#[derive(Debug, Clone)]
pub struct Sha256Hasher {
    inner: sha2::Sha256,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            inner: sha2::Sha256::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        self.inner.finalize().into()
    }

    pub fn finalize_hex(self) -> String {
        encode_digest_hex(&self.finalize())
    }
}

fn encode_digest_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn validate_expected_sha256_hex(expected_hex: &str) -> Result<String, String> {
    let trimmed = expected_hex.trim();
    if trimmed.is_empty() {
        return Err("missing expected SHA-256 digest".to_string());
    }
    if trimmed
        .to_ascii_uppercase()
        .contains("REPLACE_WITH_SHA256")
    {
        return Err(format!(
            "unpinned placeholder SHA-256 sentinel rejected: `{trimmed}`"
        ));
    }
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "malformed SHA-256 hex digest (expected 64 hex chars): `{trimmed}`"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(crate) fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
    let sym = fs::symlink_metadata(path)?;
    if sym.file_type().is_symlink() || !sym.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing symlink or non-regular file `{}`", path.display()),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("target `{}` must be a regular file", path.display()),
        ));
    }
    Ok(file)
}

pub(crate) fn read_bounded_file_nofollow(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut file = open_regular_file_nofollow(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file `{}` size {} exceeds safety cap of {} bytes",
                path.display(),
                meta.len(),
                max_bytes
            ),
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    let mut chunk = [0u8; SHA256_STREAM_CHUNK_BYTES];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "file `{}` read exceeded safety cap of {} bytes",
                            path.display(),
                            max_bytes
                        ),
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(buf)
}

/// Stream-hash an already-opened regular file via `pread` (`FileExt::read_at`) from offset `0`
/// without mutating the file descriptor seek offset (zero-TOCTOU verification for `PreadEmbeddingTable`).
pub(crate) fn verify_open_file_sha256_pread(
    file: &File,
    expected_hex: &str,
    label: &str,
) -> Result<String, String> {
    let expected_lower = validate_expected_sha256_hex(expected_hex)?;
    let mut hasher = Sha256Hasher::new();
    let mut chunk = [0u8; SHA256_STREAM_CHUNK_BYTES];
    let mut offset = 0u64;
    loop {
        match file.read_at(&mut chunk, offset) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&chunk[..n]);
                offset = offset.saturating_add(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed reading `{label}` for SHA-256 verification: {e}")),
        }
    }
    let actual = hasher.finalize_hex();
    if !constant_time_eq(actual.as_bytes(), expected_lower.as_bytes()) {
        return Err(format!(
            "CORTEX_ERR_CHECKSUM_MISMATCH: `{label}` expected `{expected_lower}`, computed `{actual}`"
        ));
    }
    Ok(actual)
}

/// Compute lowercase 64-char FIPS 180-4 `SHA-256` hex digest of a regular file opened with
/// `O_NOFOLLOW | O_NONBLOCK` using bounded streaming `64 KiB` reads.
pub fn sha256_file_hex_nofollow(path: &Path) -> io::Result<String> {
    let mut file = open_regular_file_nofollow(path)?;
    let mut hasher = Sha256Hasher::new();
    let mut chunk = [0u8; SHA256_STREAM_CHUNK_BYTES];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => hasher.update(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize_hex())
}

/// Verify a regular file (`O_NOFOLLOW | O_NONBLOCK`) against `expected_hex` using constant-time
/// hex comparison. Rejects symlinks, empty digests, unpinned `REPLACE_WITH_SHA256*` sentinels,
/// malformed digests, and mismatches. Returns the verified lowercase 64-char hex digest on success.
pub fn verify_file_sha256_nofollow(path: &Path, expected_hex: &str) -> Result<String, String> {
    let expected_lower = validate_expected_sha256_hex(expected_hex)?;
    let actual = sha256_file_hex_nofollow(path)
        .map_err(|e| format!("failed hashing `{}`: {e}", path.display()))?;
    if !constant_time_eq(actual.as_bytes(), expected_lower.as_bytes()) {
        return Err(format!(
            "CORTEX_ERR_CHECKSUM_MISMATCH: `{}` expected `{expected_lower}`, computed `{actual}`",
            path.display()
        ));
    }
    Ok(actual)
}

/// Load a regular file (`O_NOFOLLOW | O_NONBLOCK`, `<= max_bytes`, zero `mmap`) into memory while
/// simultaneously computing its FIPS 180-4 `SHA-256` digest in a single pass, eliminating any
/// TOCTOU window between digest verification and model deserialization (`ADR-0006` §1).
pub fn read_file_verified_sha256_nofollow(
    path: &Path,
    expected_hex: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let expected_lower = validate_expected_sha256_hex(expected_hex)?;
    let mut file = open_regular_file_nofollow(path)
        .map_err(|e| format!("failed opening `{}`: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed reading metadata for `{}`: {e}", path.display()))?;
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "file `{}` size {} exceeds safety cap of {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }

    let mut out = Vec::with_capacity((meta.len() as usize).min(4 * 1024 * 1024));
    let mut hasher = Sha256Hasher::new();
    let mut chunk = [0u8; SHA256_STREAM_CHUNK_BYTES];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    return Err(format!(
                        "file `{}` read exceeded safety cap of {} bytes",
                        path.display(),
                        max_bytes
                    ));
                }
                hasher.update(&chunk[..n]);
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed reading `{}`: {e}", path.display())),
        }
    }

    let actual = hasher.finalize_hex();
    if !constant_time_eq(actual.as_bytes(), expected_lower.as_bytes()) {
        return Err(format!(
            "CORTEX_ERR_CHECKSUM_MISMATCH: `{}` expected `{expected_lower}`, computed `{actual}`",
            path.display()
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cx_sha256_{tag}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn fips_180_4_nist_standard_vectors_and_streaming_boundaries() {
        // Official NIST FIPS 180-4 / CAVP SHA-256 test vectors.
        let vectors: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];

        for &(input, expected) in vectors {
            // Single-shot update
            let mut h1 = Sha256Hasher::new();
            h1.update(input);
            assert_eq!(h1.finalize_hex(), expected);

            // Byte-by-byte streaming update (exercises every buffer boundary)
            let mut h2 = Sha256Hasher::new();
            for b in input {
                h2.update(std::slice::from_ref(b));
            }
            assert_eq!(h2.finalize_hex(), expected);

            // Odd chunk size (7 bytes)
            let mut h3 = Sha256Hasher::new();
            for chunk in input.chunks(7) {
                h3.update(chunk);
            }
            assert_eq!(h3.finalize_hex(), expected);
        }

        // NIST 1,000,000 repetitions of 'a'
        let mut h_mil = Sha256Hasher::new();
        let block = [b'a'; 1000];
        for _ in 0..1000 {
            h_mil.update(&block);
        }
        assert_eq!(
            h_mil.finalize_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );

        // Padding boundary lengths (55, 56, 63, 64, 65, 128, 70_000 bytes) parity with one-shot `sha256_hex`
        for &len in &[55usize, 56, 63, 64, 65, 119, 120, 127, 128, 70_000] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
            let mut hs = Sha256Hasher::new();
            for chunk in payload.chunks(137) {
                hs.update(chunk);
            }
            assert_eq!(hs.finalize_hex(), crate::orchestrate_core::sha256_hex(&payload));
        }
    }

    #[test]
    fn nofollow_file_verify_single_pass_read_and_tamper_rejection() {
        let dir = unique_tmp_dir("nofollow");
        let file_path = dir.join("weights.bin");
        let payload = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        fs::write(&file_path, payload).expect("write");

        let expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        assert_eq!(sha256_file_hex_nofollow(&file_path).expect("hash"), expected);
        assert_eq!(
            verify_file_sha256_nofollow(&file_path, &expected.to_ascii_uppercase())
                .expect("verify uppercase"),
            expected
        );

        let loaded = read_file_verified_sha256_nofollow(&file_path, expected, 1024)
            .expect("single-pass verified read");
        assert_eq!(loaded.as_slice(), payload);

        // Rejects symlink via O_NOFOLLOW
        let link_path = dir.join("weights.link");
        symlink(&file_path, &link_path).expect("symlink");
        assert!(sha256_file_hex_nofollow(&link_path).is_err());
        assert!(verify_file_sha256_nofollow(&link_path, expected).is_err());
        assert!(read_file_verified_sha256_nofollow(&link_path, expected, 1024).is_err());

        // Rejects max_bytes overflow
        let cap_err = read_file_verified_sha256_nofollow(&file_path, expected, 16)
            .expect_err("must enforce max_bytes");
        assert!(cap_err.contains("exceeds safety cap"));

        // Rejects placeholder sentinel and malformed digests
        assert!(
            verify_file_sha256_nofollow(&file_path, "REPLACE_WITH_SHA256_MACOS")
                .expect_err("placeholder must fail")
                .contains("placeholder")
        );
        assert!(verify_file_sha256_nofollow(&file_path, "deadbeef").is_err());

        // Rejects 1-bit tamper
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0x01;
        let tampered_path = dir.join("tampered.bin");
        fs::write(&tampered_path, &tampered).expect("write tampered");
        let mismatch = read_file_verified_sha256_nofollow(&tampered_path, expected, 1024)
            .expect_err("1-bit tamper must fail closed");
        assert!(mismatch.contains("CORTEX_ERR_CHECKSUM_MISMATCH"));

        let _ = fs::remove_dir_all(&dir);
    }
}
