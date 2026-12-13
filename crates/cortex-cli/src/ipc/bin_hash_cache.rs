//! Authenticated per-user `fstat`-keyed BLAKE3 sidecar cache for `current_exe` hashing.
//!
//! Opens the executable file descriptor once, reads `fstat` metadata `(dev, ino, len, mtime,
//! ctime)` from that exact handle, verifies an HMAC-authenticated `0600` cache marker inside the
//! private `0700` dedup directory, and streams the already-open descriptor into BLAKE3 on miss.
//! Any metadata change (including `ctime`-only edits or inode swaps) invalidates the cache entry.

#![forbid(unsafe_code)]

use crate::harnesses::stateless_fallback::{
    current_unix_time, is_timestamp_fresh, load_or_create_dedup_key, read_verified_marker,
    resolve_private_dedup_dir, write_marker_atomic,
};
use crate::ipc::{BINARY_HASH_READ_BUFFER_BYTES, constant_time_eq, current_euid};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const BIN_HASH_MAC_DOMAIN: &str = "bin-hash-v1";
const MAX_BIN_HASH_MARKER_BYTES: u64 = 512;

fn format_file_stat_fingerprint(meta: &fs::Metadata) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec()
    )
}

fn is_too_fresh_to_cache(meta: &fs::Metadata, now_secs: u64, now_nanos: u32) -> bool {
    if meta.mtime() < 0 || meta.ctime() < 0 {
        return true;
    }
    if meta.mtime_nsec() == 0 && meta.ctime_nsec() == 0 {
        return (meta.mtime() as u64) >= now_secs || (meta.ctime() as u64) >= now_secs;
    }
    const COARSE_TICK_GUARD_NS: i128 = 50_000_000;
    let now_ns = i128::from(now_secs) * 1_000_000_000 + i128::from(now_nanos);
    let m_ns = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
    let c_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
    now_ns.saturating_sub(m_ns) < COARSE_TICK_GUARD_NS
        || now_ns.saturating_sub(c_ns) < COARSE_TICK_GUARD_NS
}

fn compute_bin_hash_mac(
    key: &[u8; 32],
    path_tag: &str,
    stat_fp: &str,
    digest: &str,
    ts: u64,
) -> String {
    let msg = format!("{BIN_HASH_MAC_DOMAIN}\0{path_tag}\0{stat_fp}\0{digest}\0{ts}");
    blake3::keyed_hash(key, msg.as_bytes()).to_hex().as_str()[..32].to_string()
}

fn is_valid_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn stream_open_file_blake3(file: &mut File) -> io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; BINARY_HASH_READ_BUFFER_BYTES];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Hash `path` using BLAKE3, reusing an HMAC-authenticated `0600` sidecar entry in `cache_dir`
/// whenever the open descriptor's `(dev, ino, len, mtime, ctime)` matches.
pub(crate) fn hash_file_blake3_cached_in_dir(
    path: &Path,
    cache_dir_opt: Option<&Path>,
    euid: u32,
) -> io::Result<String> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    let stat_fp = format_file_stat_fingerprint(&meta);
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let path_tag = blake3::hash(canon.to_string_lossy().as_bytes())
        .to_hex()
        .as_str()[..16]
        .to_string();
    let prefix = format!("bin-hash-{path_tag}");
    let (now_secs, now_nanos) = current_unix_time();

    let key_and_marker = cache_dir_opt.and_then(|dir| {
        let dk = load_or_create_dedup_key(dir, euid)?;
        Some((dir, dir.join(format!("{prefix}.seen")), dk))
    });

    if let Some((_dir, marker, dk)) = key_and_marker.as_ref()
        && let Some(raw) = read_verified_marker(marker, MAX_BIN_HASH_MARKER_BYTES, euid)
    {
        let mut parts = raw.trim().split('\t');
        if let (Some(fp_s), Some(digest_s), Some(ts_s), Some(mac_s), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) && let Ok(ts) = ts_s.parse::<u64>()
            && is_timestamp_fresh(ts, now_secs)
            && is_valid_hex_64(digest_s)
            && constant_time_eq(fp_s.as_bytes(), stat_fp.as_bytes())
            && constant_time_eq(
                compute_bin_hash_mac(dk, &path_tag, fp_s, digest_s, ts).as_bytes(),
                mac_s.as_bytes(),
            )
        {
            return Ok(digest_s.to_string());
        }
    }

    let digest = stream_open_file_blake3(&mut file)?;
    if !is_too_fresh_to_cache(&meta, now_secs, now_nanos)
        && let Some((dir, marker, dk)) = key_and_marker.as_ref()
    {
        let mac = compute_bin_hash_mac(dk, &path_tag, &stat_fp, &digest, now_secs);
        let payload = format!("{stat_fp}\t{digest}\t{now_secs}\t{mac}\n");
        write_marker_atomic(dir, marker, &prefix, payload.as_bytes(), now_secs, now_nanos);
    }
    Ok(digest)
}

/// Hash an executable path using the authenticated per-user private dedup cache directory.
pub fn hash_file_blake3_cached(path: &Path) -> io::Result<String> {
    let euid = current_euid();
    let cache_dir = resolve_private_dedup_dir(euid);
    hash_file_blake3_cached_in_dir(path, cache_dir.as_deref(), euid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn bin_hash_cache_hits_and_invalidates_on_ctime_or_tamper() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-bin-hash-cache-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&root).unwrap();
        let cache_dir = root.join("dedup");
        fs::DirBuilder::new().mode(0o700).create(&cache_dir).unwrap();
        let bin = root.join("cortex-bin");
        fs::write(&bin, b"binary-payload-v1").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(60));
        let euid = current_euid();

        let expected_v1 = blake3::hash(b"binary-payload-v1").to_hex().to_string();
        let first = hash_file_blake3_cached_in_dir(&bin, Some(&cache_dir), euid).unwrap();
        assert_eq!(first, expected_v1);

        // Cache marker exists and validates cleanly on second call.
        let second = hash_file_blake3_cached_in_dir(&bin, Some(&cache_dir), euid).unwrap();
        assert_eq!(second, expected_v1);

        // Tamper the marker digest without valid MAC -> must fail closed and recompute real digest.
        let canon = fs::canonicalize(&bin).unwrap();
        let path_tag = blake3::hash(canon.to_string_lossy().as_bytes())
            .to_hex()
            .as_str()[..16]
            .to_string();
        let marker = cache_dir.join(format!("bin-hash-{path_tag}.seen"));
        let raw = fs::read_to_string(&marker).unwrap();
        let forged = raw.replace(&expected_v1, &"0".repeat(64));
        fs::write(&marker, forged).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        let after_tamper = hash_file_blake3_cached_in_dir(&bin, Some(&cache_dir), euid).unwrap();
        assert_eq!(after_tamper, expected_v1, "forged cache entry must be rejected");

        // In-place overwrite with identical length + chmod (changing ctime) invalidates the cache.
        fs::write(&bin, b"binary-payload-v2").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let expected_v2 = blake3::hash(b"binary-payload-v2").to_hex().to_string();
        let third = hash_file_blake3_cached_in_dir(&bin, Some(&cache_dir), euid).unwrap();
        assert_eq!(third, expected_v2, "replaced binary must invalidate cached digest");

        let _ = fs::remove_dir_all(&root);
    }
}
