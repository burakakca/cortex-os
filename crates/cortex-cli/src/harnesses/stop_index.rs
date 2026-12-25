//! Safe Git index (`DIRC` v2/v3/v4) seeding for `Stop` snapshot gates.
//!
//! Validates every index entry (`CE_VALID`, `CE_SKIP_WORKTREE`, `CE_INTENT_TO_ADD`, conflict
//! stages 1–3) and extension (`link`, `sdir`, unknown mandatory extensions), strips `UNTR` /
//! `FSMN` (plus offset-bearing `EOIE` / `IEOT` whenever stripping occurs), recomputes the
//! 20-byte RFC 3174 SHA-1 trailer in pure safe Rust, and preserves `src_mtime` for racy-git safety.

#![forbid(unsafe_code)]

use crate::harnesses::guard_core::resolve_git_head_oid;
use crate::ipc::current_euid;
use std::borrow::Cow;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static STOP_IDX_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) struct ScopedPrivateStopDir(pub(crate) PathBuf);

impl Drop for ScopedPrivateStopDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Create an exclusive `0700` scratch directory in `$TMPDIR` using a 128-bit CSPRNG nonce and
/// non-recursive `DirBuilder::mode(0o700).create` (atomic `EEXIST` retry), then verify non-symlink
/// directory ownership (`uid == euid`) and strict `0700` mode (`M9`).
pub(crate) fn create_private_stop_index_dir() -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    let euid = current_euid();
    for _ in 0..8 {
        let nonce = cortex_core::retrieval::generate_csprng_nonce_hex()
            .map_err(|e| io::Error::other(format!("CSPRNG nonce failed: {e}")))?;
        let seq = STOP_IDX_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("cx-stop-idx-{}-{nonce}-{seq}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&dir)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != euid
                {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "temporary stop index directory failed ownership/type check",
                    ));
                }
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
                let verified = fs::symlink_metadata(&dir)?;
                if verified.file_type().is_symlink()
                    || !verified.file_type().is_dir()
                    || verified.uid() != euid
                    || (verified.mode() & 0o077) != 0
                {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "temporary stop index directory failed 0700 permission verification",
                    ));
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed allocating unique private 0700 stop index directory",
    ))
}

/// Top-level workspace markers indicating a governed repository even if `.git` was removed.
const GOVERNED_WORKSPACE_MARKERS: &[&str] = &[
    ".cortex",
    "_genesis",
    ".agents",
    ".claude",
    ".cursor",
    ".opencode",
    ".pi",
    ".gemini",
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "policy.lock.json",
];

pub(crate) struct CommittedHeadInfo {
    pub(crate) head_oid: String,
    pub(crate) head_tree_oid: Option<String>,
    pub(crate) git_index_path: Option<PathBuf>,
}

pub(crate) enum RepoHeadState {
    Commit(CommittedHeadInfo),
    Unborn,
    NonGitClean,
    FailClosed(String),
}

fn is_valid_git_oid_hex(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn workspace_has_governance_markers(workspace_root: &Path) -> bool {
    GOVERNED_WORKSPACE_MARKERS
        .iter()
        .any(|marker| fs::symlink_metadata(workspace_root.join(marker)).is_ok())
}

pub(crate) fn detect_repo_head_state(workspace_root: &Path) -> RepoHeadState {
    if let Ok(out) = Command::new("git")
        .current_dir(workspace_root)
        .args([
            "rev-parse",
            "HEAD^{commit}",
            "HEAD^{tree}",
            "--git-path",
            "index",
        ])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines = text.lines();
        if let (Some(head_oid), Some(head_tree_oid), Some(raw_index_path), None) = (
            lines.next().map(str::trim),
            lines.next().map(str::trim),
            lines.next().map(str::trim),
            lines.next(),
        ) && is_valid_git_oid_hex(head_oid)
            && is_valid_git_oid_hex(head_tree_oid)
        {
            let git_index_path = (!raw_index_path.is_empty()).then(|| {
                let p = Path::new(raw_index_path);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    workspace_root.join(p)
                }
            });
            return RepoHeadState::Commit(CommittedHeadInfo {
                head_oid: head_oid.to_string(),
                head_tree_oid: Some(head_tree_oid.to_string()),
                git_index_path,
            });
        }
        if let Some(head_oid) = resolve_git_head_oid(workspace_root) {
            return RepoHeadState::Commit(CommittedHeadInfo {
                head_oid,
                head_tree_oid: None,
                git_index_path: None,
            });
        }
    }

    let inside_worktree = Command::new("git")
        .current_dir(workspace_root)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .ok()
        .is_some_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true");
    if inside_worktree {
        return RepoHeadState::Unborn;
    }

    if fs::symlink_metadata(workspace_root.join(".git")).is_ok() {
        return RepoHeadState::FailClosed(
            "[SNAPSHOT_ERROR] corrupt or unreadable .git repository".to_string(),
        );
    }
    if workspace_has_governance_markers(workspace_root) {
        return RepoHeadState::FailClosed(
            "[SNAPSHOT_ERROR] governed workspace missing git repository/HEAD".to_string(),
        );
    }
    RepoHeadState::NonGitClean
}

/// Upper bound (`64 MiB`) on `.git/index` copied into the private `0700` `Stop` temp index.
pub(crate) const MAX_SEED_GIT_INDEX_BYTES: usize = 64 * 1024 * 1024;

/// Pure-Rust RFC 3174 SHA-1 digest used exclusively for Git index v2/v3/v4 trailer recomputation.
pub(crate) fn sha1_rfc3174(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let process_block = |block: &[u8; 64],
                         h0: &mut u32,
                         h1: &mut u32,
                         h2: &mut u32,
                         h3: &mut u32,
                         h4: &mut u32| {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (*h0, *h1, *h2, *h3, *h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        *h0 = h0.wrapping_add(a);
        *h1 = h1.wrapping_add(b);
        *h2 = h2.wrapping_add(c);
        *h3 = h3.wrapping_add(d);
        *h4 = h4.wrapping_add(e);
    };

    let full_blocks = data.len() / 64;
    for block in data[..full_blocks * 64].as_chunks::<64>().0 {
        process_block(block, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
    }

    let rem = &data[full_blocks * 64..];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail_len = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail_len - 8..total_tail_len].copy_from_slice(&bit_len.to_be_bytes());
    for block in tail[..total_tail_len].as_chunks::<64>().0 {
        process_block(block, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Validate a Git index buffer (`DIRC` v2/v3/v4) for safe `Stop` seeding, returning either the
/// verbatim buffer (when no volatile cache extensions are present) or a rewritten buffer with
/// `UNTR` / `FSMN` / `EOIE` / `IEOT` stripped and a fresh RFC 3174 SHA-1 trailer.
///
/// Fails closed (`None`) on `CE_VALID` (`assume-unchanged`), merge stages 1–3, any v3/v4
/// extended flags (`CE_SKIP_WORKTREE`, `CE_INTENT_TO_ADD`), split-index (`link`), sparse-dir
/// (`sdir`), unknown extensions, truncated records, or SHA-256 repos needing extension stripping.
pub(crate) fn prepare_safe_git_index_for_stop_seed<'a>(
    buf: &'a [u8],
    oid_len: usize,
) -> Option<Cow<'a, [u8]>> {
    if oid_len != 20 && oid_len != 32 {
        return None;
    }
    if buf.len() < 12 + oid_len || &buf[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if !matches!(version, 2..=4) {
        return None;
    }
    let entry_count = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    let payload_end = buf.len() - oid_len;
    let base_fixed_len = 42 + oid_len;
    let mut pos = 12usize;

    for _ in 0..entry_count {
        let flags_end = pos.checked_add(base_fixed_len)?;
        if flags_end > payload_end {
            return None;
        }
        let flags = u16::from_be_bytes([buf[flags_end - 2], buf[flags_end - 1]]);
        // Reject `CE_VALID` (0x8000) and conflict stages 1/2/3 (0x3000).
        if (flags & 0xB000) != 0 {
            return None;
        }
        let has_extended = (flags & 0x4000) != 0;
        let (entry_fixed_len, name_start) = if has_extended {
            if version < 3 {
                return None;
            }
            let ext_end = flags_end.checked_add(2)?;
            if ext_end > payload_end {
                return None;
            }
            let ext_flags = u16::from_be_bytes([buf[flags_end], buf[flags_end + 1]]);
            // Reject `CE_SKIP_WORKTREE` (0x4000), `CE_INTENT_TO_ADD` (0x2000), and any unknown flag.
            if ext_flags != 0 {
                return None;
            }
            (base_fixed_len + 2, ext_end)
        } else {
            (base_fixed_len, flags_end)
        };

        if version == 4 {
            // Prefix-compressed path: big-endian offset-encoding varint + NUL-terminated suffix, no padding.
            let mut p = name_start;
            let mut varint_bytes = 0usize;
            loop {
                if p >= payload_end || varint_bytes >= 10 {
                    return None;
                }
                let b = buf[p];
                p += 1;
                varint_bytes += 1;
                if (b & 0x80) == 0 {
                    break;
                }
            }
            let rel_nul = buf[p..payload_end].iter().position(|&b| b == 0)?;
            pos = p.checked_add(rel_nul)?.checked_add(1)?;
        } else {
            if name_start >= payload_end {
                return None;
            }
            let masked_len = (flags & 0x0FFF) as usize;
            let actual_name_len = if masked_len < 0x0FFF {
                let nul_pos = name_start.checked_add(masked_len)?;
                if nul_pos >= payload_end || buf[nul_pos] != 0 {
                    return None;
                }
                masked_len
            } else {
                buf[name_start..payload_end].iter().position(|&b| b == 0)?
            };
            let raw_len = entry_fixed_len.checked_add(actual_name_len)?;
            let padded_len = raw_len.checked_add(8).map(|v| v & !7)?;
            pos = pos.checked_add(padded_len)?;
        }
        if pos > payload_end {
            return None;
        }
    }

    let entries_end = pos;
    let mut kept_extensions: Vec<&[u8]> = Vec::new();
    let mut needs_strip = false;

    while pos < payload_end {
        let hdr_end = pos.checked_add(8)?;
        if hdr_end > payload_end {
            return None;
        }
        let sig = &buf[pos..pos + 4];
        let ext_size =
            u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]) as usize;
        let ext_end = hdr_end.checked_add(ext_size)?;
        if ext_end > payload_end {
            return None;
        }
        match sig {
            b"TREE" | b"REUC" => kept_extensions.push(&buf[pos..ext_end]),
            b"EOIE" | b"IEOT" => {}
            b"UNTR" | b"FSMN" => {
                needs_strip = true;
            }
            // Reject split-index (`link`), sparse-dir (`sdir`), and any unknown extension.
            _ => return None,
        }
        pos = ext_end;
    }
    if pos != payload_end {
        return None;
    }

    if !needs_strip {
        return Some(Cow::Borrowed(buf));
    }
    // Rewriting requires recomputing the index trailer; fall back to `read-tree HEAD` on SHA-256 repos.
    if oid_len != 20 {
        return None;
    }

    let kept_ext_bytes: usize = kept_extensions.iter().map(|s| s.len()).sum();
    let mut rebuilt = Vec::with_capacity(entries_end + kept_ext_bytes + 20);
    rebuilt.extend_from_slice(&buf[..entries_end]);
    for ext in kept_extensions {
        rebuilt.extend_from_slice(ext);
    }
    let checksum = sha1_rfc3174(&rebuilt);
    rebuilt.extend_from_slice(&checksum);
    Some(Cow::Owned(rebuilt))
}

/// Safely seed `dst_tmp_index` (`0600`, `O_NOFOLLOW`) from the repo's Git index via
/// `O_NOFOLLOW | O_NONBLOCK`, checking regular file + EUID + `<= 64 MiB` + safe v2/v3/v4 DIRC
/// layout, stripping volatile `UNTR`/`FSMN` cache extensions when present, and preserving `mtime`.
pub(crate) fn seed_stop_temp_index_from_git_index(
    src_index_path: &Path,
    dst_tmp_index: &Path,
    expected_oid_hex_len: usize,
) -> bool {
    let oid_len = match expected_oid_hex_len {
        40 => 20,
        64 => 32,
        _ => return false,
    };
    let euid = current_euid();
    let Ok(lmeta) = fs::symlink_metadata(src_index_path) else {
        return false;
    };
    if lmeta.file_type().is_symlink()
        || !lmeta.file_type().is_file()
        || lmeta.uid() != euid
        || lmeta.len() > MAX_SEED_GIT_INDEX_BYTES as u64
    {
        return false;
    }
    let Ok(mut src_file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src_index_path)
    else {
        return false;
    };
    let Ok(fmeta) = src_file.metadata() else {
        return false;
    };
    if !fmeta.file_type().is_file()
        || fmeta.uid() != euid
        || fmeta.len() > MAX_SEED_GIT_INDEX_BYTES as u64
    {
        return false;
    }
    let Ok(src_mtime) = fmeta.modified() else {
        return false;
    };
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    if (&mut src_file)
        .take((MAX_SEED_GIT_INDEX_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_SEED_GIT_INDEX_BYTES
    {
        return false;
    }
    let Some(prepared) = prepare_safe_git_index_for_stop_seed(&buf, oid_len) else {
        return false;
    };

    let Ok(mut dst_file) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dst_tmp_index)
    else {
        return false;
    };
    if dst_file.write_all(&prepared).is_err() || dst_file.set_modified(src_mtime).is_err() {
        drop(dst_file);
        let _ = fs::remove_file(dst_tmp_index);
        return false;
    }
    true
}

fn run_add_and_write_tree(workspace_root: &Path, tmp_index: &Path) -> Result<String, &'static str> {
    let add_out = Command::new("git")
        .current_dir(workspace_root)
        .env("GIT_INDEX_FILE", tmp_index)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.ignoreStat=false",
            "add",
            "-A",
        ])
        .output();
    if add_out.map(|o| !o.status.success()).unwrap_or(true) {
        return Err("[SNAPSHOT_ERROR] git add -A failed");
    }
    let tree_out = Command::new("git")
        .current_dir(workspace_root)
        .env("GIT_INDEX_FILE", tmp_index)
        .args(["write-tree"])
        .output()
        .map_err(|_| "[SNAPSHOT_ERROR] git write-tree failed")?;
    if !tree_out.status.success() {
        return Err("[SNAPSHOT_ERROR] git write-tree exited non-zero");
    }
    let snap_tree = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
    if snap_tree.is_empty() {
        return Err("[SNAPSHOT_ERROR] empty git snapshot tree");
    }
    Ok(snap_tree)
}

pub(crate) fn build_stop_snapshot_tree(
    workspace_root: &Path,
    tmp_index: &Path,
    has_committed_head: bool,
    head_oid: &str,
    git_index_path: Option<&Path>,
) -> Result<String, &'static str> {
    if has_committed_head
        && git_index_path
            .is_some_and(|src| seed_stop_temp_index_from_git_index(src, tmp_index, head_oid.len()))
    {
        if let Ok(tree) = run_add_and_write_tree(workspace_root, tmp_index) {
            return Ok(tree);
        }
        let _ = fs::remove_file(tmp_index);
    }
    if has_committed_head {
        let _ = Command::new("git")
            .current_dir(workspace_root)
            .env("GIT_INDEX_FILE", tmp_index)
            .args(["read-tree", head_oid])
            .output();
    }
    run_add_and_write_tree(workspace_root, tmp_index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn hex20(bytes: [u8; 20]) -> String {
        let mut s = String::with_capacity(40);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn sha1_rfc3174_matches_standard_fips_vectors() {
        assert_eq!(hex20(sha1_rfc3174(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex20(sha1_rfc3174(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            hex20(sha1_rfc3174(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            hex20(sha1_rfc3174(&vec![b'a'; 1_000_000])),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn v4_index_with_untracked_cache_strips_untr_and_produces_valid_git_snapshot_tree() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-stop-idx-v4-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src")).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&base)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "idx@cortex.local"]);
        git(&["config", "user.name", "Idx Test"]);
        git(&["config", "index.version", "4"]);
        git(&["config", "core.untrackedCache", "true"]);
        fs::write(base.join("src/alpha.rs"), "pub fn a() {}\n").unwrap();
        fs::write(base.join("src/beta.rs"), "pub fn b() {}\n").unwrap();
        git(&["update-index", "--index-version", "4"]);
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "v4 init"]);
        // Force `UNTR` extension creation via `git status`.
        git(&["status", "--porcelain"]);

        let head_oid = git(&["rev-parse", "HEAD"]);
        let head_tree = git(&["rev-parse", "HEAD^{tree}"]);
        let raw_idx = fs::read(base.join(".git/index")).unwrap();
        assert_eq!(u32::from_be_bytes([raw_idx[4], raw_idx[5], raw_idx[6], raw_idx[7]]), 4);
        assert!(raw_idx.windows(4).any(|w| w == b"UNTR"), "fixture should contain UNTR extension");

        let dst_tmp = base.join("seeded-v4.index");
        assert!(
            seed_stop_temp_index_from_git_index(&base.join(".git/index"), &dst_tmp, head_oid.len()),
            "v4 index with UNTR must strip UNTR and seed cleanly"
        );
        let seeded_bytes = fs::read(&dst_tmp).unwrap();
        assert!(!seeded_bytes.windows(4).any(|w| w == b"UNTR"), "UNTR must be stripped");

        // Verify git accepts the stripped + SHA-1-recomputed index cleanly and detects untracked files.
        fs::write(base.join("src/gamma.rs"), "pub fn c() {}\n").unwrap();
        let add_out = Command::new("git")
            .current_dir(&base)
            .env("GIT_INDEX_FILE", &dst_tmp)
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "-c",
                "core.ignoreStat=false",
                "add",
                "-A",
            ])
            .output()
            .unwrap();
        assert!(
            add_out.status.success(),
            "git add -A on stripped v4 index failed: {}",
            String::from_utf8_lossy(&add_out.stderr)
        );
        let tree_out = Command::new("git")
            .current_dir(&base)
            .env("GIT_INDEX_FILE", &dst_tmp)
            .args(["write-tree"])
            .output()
            .unwrap();
        assert!(tree_out.status.success());
        let snap_tree = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
        assert_ne!(snap_tree, head_tree, "new untracked file must change snapshot tree");

        // Intent-to-add (`git add -N`) sets CE_INTENT_TO_ADD in v3/v4 -> must fail closed!
        fs::write(base.join("src/intent.rs"), "pub fn d() {}\n").unwrap();
        git(&["add", "-N", "src/intent.rs"]);
        let dst_ita = base.join("seeded-ita.index");
        assert!(
            !seed_stop_temp_index_from_git_index(&base.join(".git/index"), &dst_ita, head_oid.len()),
            "CE_INTENT_TO_ADD must be rejected"
        );
        assert!(!dst_ita.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
