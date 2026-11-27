//! Pure-Rust FIPS 180-4 streaming `SHA-256` verifier with `O_NOFOLLOW | O_NONBLOCK` regular-file
//! enforcement and single-pass zero-TOCTOU verified file loading (`ADR-0006` §1, `H14`).

#![forbid(unsafe_code)]

use crate::ipc_auth::constant_time_eq;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

const SHA256_STREAM_CHUNK_BYTES: usize = 64 * 1024;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

const SHA256_INIT_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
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

/// Pure-Rust streaming FIPS 180-4 `SHA-256` hasher (`O(1)` memory, zero external crates).
#[derive(Debug, Clone)]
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
    pub fn new() -> Self {
        Self {
            state: SHA256_INIT_STATE,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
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
            sha256_compress(&mut self.state, &block);
            self.buf_len = 0;
            data = &data[need..];
        }

        let (chunks, rem) = data.as_chunks::<64>();
        for chunk in chunks {
            sha256_compress(&mut self.state, chunk);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            sha256_compress(&mut self.state, &block);
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let last = self.buf;
        sha256_compress(&mut self.state, &last);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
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
