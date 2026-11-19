//! Team ADR maintainer registry (`_genesis/maintainers.toml`) parser and `SSHSIG` / deterministic
//! test-ring signature verifier (`D2`, zero external TOML/crypto crate dependencies).

#![forbid(unsafe_code)]

use crate::ipc_auth::constant_time_eq;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

/// Upper bound (`64 KiB`) on `_genesis/maintainers.toml`.
pub const MAX_MAINTAINERS_TOML_BYTES: usize = 64 * 1024;

/// Canonical OpenSSH `SSHSIG` namespace (`ssh-keygen -Y sign/verify -n cortex-adr-v1`).
pub const CORTEX_SSHSIG_NAMESPACE: &str = "cortex-adr-v1";

/// Hermetic deterministic keyed-BLAKE3 test-ring public-key prefix for sandboxed unit tests.
pub const TEST_RING_PUBKEY_PREFIX: &str = "test-blake3-v1:";

/// Hermetic deterministic keyed-BLAKE3 signature prefix (`test-blake3-sig-v1:<id>:<64-hex>`).
pub const TEST_RING_SIG_PREFIX: &str = "test-blake3-sig-v1:";

static SSHSIG_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainerEntry {
    pub id: String,
    pub name: String,
    pub role: String,
    pub pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_after: Option<String>,
}

impl MaintainerEntry {
    /// Return `true` iff this maintainer key has not been revoked at `reference_iso`.
    pub fn is_active_at(&self, reference_iso: &str) -> bool {
        let Some(raw_cutoff) = self.revoked_after.as_deref().map(str::trim) else {
            return true;
        };
        if raw_cutoff.is_empty() {
            return true;
        }
        let ref_trimmed = reference_iso.trim();
        if ref_trimmed.is_empty() {
            return false;
        }
        let effective_cutoff = if raw_cutoff.len() == 10 {
            format!("{raw_cutoff}T23:59:59Z")
        } else {
            raw_cutoff.to_string()
        };
        ref_trimmed <= effective_cutoff.as_str()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainersRegistry {
    pub maintainers: Vec<MaintainerEntry>,
    #[serde(default)]
    pub quorum_two_way_door: Option<usize>,
    #[serde(default)]
    pub quorum_one_way_door: Option<usize>,
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_string_val(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => return Err("unterminated escape in TOML string".to_string()),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        Ok(t[1..t.len() - 1].to_string())
    } else if !t.is_empty() && !t.contains(char::is_whitespace) {
        Ok(t.to_string())
    } else {
        Err(format!("invalid TOML string value: `{t}`"))
    }
}

fn is_valid_maintainer_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
}

fn is_valid_pubkey(pk: &str) -> bool {
    let t = pk.trim();
    t.starts_with("ssh-ed25519 ")
        || t.starts_with("sk-ssh-ed25519@openssh.com ")
        || t.starts_with("ecdsa-sha2-")
        || t.starts_with("sk-ecdsa-sha2-")
        || (t.starts_with(TEST_RING_PUBKEY_PREFIX)
            && t[TEST_RING_PUBKEY_PREFIX.len()..].len() == 64
            && t[TEST_RING_PUBKEY_PREFIX.len()..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit()))
}

impl MaintainersRegistry {
    /// Deterministic zero-dependency parser for `_genesis/maintainers.toml` (`[[maintainers]]`).
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_MAINTAINERS_TOML_BYTES {
            return Err(format!(
                "maintainers.toml exceeds {MAX_MAINTAINERS_TOML_BYTES} bytes limit"
            ));
        }

        let mut maintainers = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut cur: Option<(String, String, String, String, Option<String>)> = None;
        let mut in_entry = false;
        let mut quorum_two_way_door = None;
        let mut quorum_one_way_door = None;

        let flush = |cur_opt: &mut Option<(String, String, String, String, Option<String>)>,
                     out: &mut Vec<MaintainerEntry>,
                     seen: &mut HashSet<String>|
         -> Result<(), String> {
            let Some((id, name, role, pubkey, revoked_after)) = cur_opt.take() else {
                return Ok(());
            };
            if !is_valid_maintainer_id(&id) {
                return Err(format!("invalid or missing maintainer `id`: `{id}`"));
            }
            if !seen.insert(id.clone()) {
                return Err(format!("duplicate maintainer `id` in maintainers.toml: `{id}`"));
            }
            if !is_valid_pubkey(&pubkey) {
                return Err(format!("unsupported or malformed `pubkey` for maintainer `{id}`"));
            }
            out.push(MaintainerEntry {
                name: if name.is_empty() { id.clone() } else { name },
                role: if role.is_empty() {
                    "maintainer".to_string()
                } else {
                    role
                },
                id,
                pubkey: pubkey.trim().to_string(),
                revoked_after: revoked_after.filter(|s| !s.trim().is_empty()),
            });
            Ok(())
        };

        for (line_no, raw_line) in raw.lines().enumerate() {
            let clean = strip_toml_comment(raw_line).trim();
            if clean.is_empty() {
                continue;
            }
            if clean == "[[maintainers]]" {
                flush(&mut cur, &mut maintainers, &mut seen_ids)?;
                cur = Some((String::new(), String::new(), String::new(), String::new(), None));
                in_entry = true;
                continue;
            }
            if clean.starts_with('[') {
                return Err(format!("unsupported TOML table header at line {}: `{clean}`", line_no + 1));
            }
            let Some((k_raw, v_raw)) = clean.split_once('=') else {
                return Err(format!("expected `key = value` at line {}: `{clean}`", line_no + 1));
            };
            let key = k_raw.trim();
            if !in_entry {
                let val_str = parse_toml_string_val(v_raw)?;
                if matches!(key, "quorum_two_way_door" | "quorum_one_way_door") {
                    let q = val_str.parse::<usize>().map_err(|_| {
                        format!("invalid `{key}` at line {}: `{val_str}`", line_no + 1)
                    })?;
                    if key == "quorum_two_way_door" {
                        quorum_two_way_door = Some(q);
                    } else {
                        quorum_one_way_door = Some(q);
                    }
                }
                continue;
            }
            let val = parse_toml_string_val(v_raw)?;
            let entry = cur.as_mut().expect("active [[maintainers]] entry");
            match key {
                "id" => entry.0 = val,
                "name" => entry.1 = val,
                "role" => entry.2 = val,
                "pubkey" => entry.3 = val,
                "revoked_after" => entry.4 = Some(val),
                other => return Err(format!("unknown key `{other}` in [[maintainers]] at line {}", line_no + 1)),
            }
        }

        flush(&mut cur, &mut maintainers, &mut seen_ids)?;
        Ok(Self {
            maintainers,
            quorum_two_way_door,
            quorum_one_way_door,
        })
    }

    /// Return the effective M-of-N HITL quorum required at `now_iso`.
    pub fn effective_quorum(&self, is_high_risk: bool, now_iso: &str) -> usize {
        let active = self.maintainers.iter().filter(|m| m.is_active_at(now_iso)).count();
        if !is_high_risk {
            self.quorum_two_way_door.unwrap_or(1).max(1)
        } else if let Some(q) = self.quorum_one_way_door {
            q.max(1)
        } else if active >= 2 {
            2
        } else {
            1
        }
    }

    /// Load `<workspace_root>/_genesis/maintainers.toml` via `O_NOFOLLOW | O_NONBLOCK`.
    pub fn load_from_workspace_nofollow(workspace_root: &Path) -> io::Result<Option<Self>> {
        let genesis = workspace_root.join("_genesis");
        match fs::symlink_metadata(&genesis) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "_genesis must be a non-symlink directory",
                ));
            }
            Ok(_) => {}
        }

        let toml_path = genesis.join("maintainers.toml");
        match fs::symlink_metadata(&toml_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "_genesis/maintainers.toml must be a regular non-symlink file",
                ));
            }
            Ok(_) => {}
        }

        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&toml_path)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() || meta.len() > MAX_MAINTAINERS_TOML_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "_genesis/maintainers.toml invalid or exceeds 64 KiB cap",
            ));
        }
        let mut buf = Vec::with_capacity(meta.len() as usize + 1);
        (&mut f)
            .take((MAX_MAINTAINERS_TOML_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_MAINTAINERS_TOML_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "_genesis/maintainers.toml read exceeded 64 KiB cap",
            ));
        }
        let text =
            String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let parsed = Self::from_toml_str(&text)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        Ok(Some(parsed))
    }
}

/// Walk up from `md_path.parent()` (stopping at the enclosing `.git` root) to locate `_genesis/maintainers.toml`.
pub fn find_ancestor_maintainers_nofollow(md_path: &Path) -> io::Result<Option<MaintainersRegistry>> {
    let start = md_path.parent().unwrap_or_else(|| Path::new("."));
    let mut cursor: PathBuf = if start.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        start.to_path_buf()
    };

    for _ in 0..32 {
        if let Some(reg) = MaintainersRegistry::load_from_workspace_nofollow(&cursor)? {
            return Ok(Some(reg));
        }
        if fs::symlink_metadata(cursor.join(".git")).is_ok() {
            break;
        }
        if !cursor.pop() {
            break;
        }
    }
    Ok(None)
}

/// Canonical byte payload signed by `SSHSIG` (`ssh-keygen -Y sign`) and the hermetic test ring.
pub fn canonical_adr_signing_payload(uid: &str, stamped_blake3: &str) -> String {
    format!(
        "{CORTEX_SSHSIG_NAMESPACE}\nuid:{}\nstamped_blake3:{}\n",
        uid.trim(),
        stamped_blake3.trim().to_ascii_lowercase()
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

pub fn format_test_ring_pubkey(key: &[u8; 32]) -> String {
    format!("{TEST_RING_PUBKEY_PREFIX}{}", hex_encode(key))
}

/// Deterministic keyed-BLAKE3 test-ring signer for hermetic unit tests without `ssh-keygen`.
pub fn sign_adr_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    uid: &str,
    stamped_blake3: &str,
) -> String {
    let payload = canonical_adr_signing_payload(uid, stamped_blake3);
    let mac = blake3::keyed_hash(key, payload.as_bytes());
    format!(
        "{TEST_RING_SIG_PREFIX}{}:{}",
        maintainer_id.trim(),
        mac.to_hex()
    )
}

/// Sign `(uid, stamped_blake3)` with an Ed25519 SSH private key via `ssh-keygen -Y sign`.
pub fn sign_adr_ssh_keygen(
    privkey_path: &Path,
    uid: &str,
    stamped_blake3: &str,
) -> io::Result<String> {
    let payload = canonical_adr_signing_payload(uid, stamped_blake3);
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-q", "-f"])
        .arg(privkey_path)
        .args(["-n", CORTEX_SSHSIG_NAMESPACE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(payload.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    String::from_utf8(out.stdout)
        .map(|s| s.trim().to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

struct ScopedSigVerifyDir(PathBuf);
impl Drop for ScopedSigVerifyDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Verify `cortex_sig` over canonical `(uid, stamped_blake3)` against active (non-revoked)
/// maintainers in `registry`, returning `Some(maintainer_id)` on cryptographic match.
pub fn verify_adr_signature(
    registry: &MaintainersRegistry,
    uid: &str,
    stamped_blake3: &str,
    cortex_sig: &str,
    signer_hint: Option<&str>,
    reference_iso: &str,
) -> Option<String> {
    let uid_clean = uid.trim();
    let stamp_clean = stamped_blake3.trim().to_ascii_lowercase();
    if uid_clean.is_empty()
        || stamp_clean.len() != 64
        || !stamp_clean.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }

    let payload = canonical_adr_signing_payload(uid_clean, &stamp_clean);
    let hint_opt = signer_hint.map(str::trim).filter(|s| !s.is_empty());
    let sig_trimmed = cortex_sig.trim();

    if let Some(rest) = sig_trimmed.strip_prefix(TEST_RING_SIG_PREFIX) {
        let (sig_id, mac_hex) = rest.split_once(':')?;
        if let Some(h) = hint_opt {
            if h != sig_id {
                return None;
            }
        }
        let m = registry
            .maintainers
            .iter()
            .find(|m| m.id == sig_id && m.is_active_at(reference_iso))?;
        let key_hex = m.pubkey.strip_prefix(TEST_RING_PUBKEY_PREFIX)?;
        let key = decode_hex_32(key_hex)?;
        let expected_mac = blake3::keyed_hash(&key, payload.as_bytes());
        return constant_time_eq(expected_mac.to_hex().as_bytes(), mac_hex.as_bytes())
            .then(|| m.id.clone());
    }

    let (embedded_id_opt, raw_pem) = if let Some(rest) = sig_trimmed.strip_prefix("sshsig:") {
        let (id_part, pem_part) = rest.split_once(':')?;
        (Some(id_part.trim()), pem_part.trim())
    } else {
        (None, sig_trimmed)
    };
    let normalized_pem = raw_pem.replace("\\n", "\n");
    if !normalized_pem.contains("-----BEGIN SSH SIGNATURE-----") {
        return None;
    }

    let effective_hint = embedded_id_opt.or(hint_opt);
    let candidates: Vec<&MaintainerEntry> = registry
        .maintainers
        .iter()
        .filter(|m| {
            m.is_active_at(reference_iso)
                && !m.pubkey.starts_with(TEST_RING_PUBKEY_PREFIX)
                && effective_hint.is_none_or(|h| m.id == h)
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }

    let seq = SSHSIG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!("cx_sshsig_{}_{seq}", std::process::id()));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&tmp_dir)
        .ok()?;
    let _guard = ScopedSigVerifyDir(tmp_dir.clone());

    let allowed_path = tmp_dir.join("allowed_signers");
    let sig_path = tmp_dir.join("adr.sig");
    let mut allowed_body = String::new();
    for m in &candidates {
        allowed_body.push_str(&format!(
            "{} namespaces=\"{CORTEX_SSHSIG_NAMESPACE}\" {}\n",
            m.id, m.pubkey
        ));
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&allowed_path)
        .and_then(|mut f| f.write_all(allowed_body.as_bytes()))
        .ok()?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&sig_path)
        .and_then(|mut f| {
            f.write_all(normalized_pem.as_bytes())?;
            f.write_all(b"\n")
        })
        .ok()?;

    for m in candidates {
        let child_res = Command::new("ssh-keygen")
            .args(["-Y", "verify", "-f"])
            .arg(&allowed_path)
            .args(["-I", &m.id, "-n", CORTEX_SSHSIG_NAMESPACE, "-s"])
            .arg(&sig_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child_res else {
            return None;
        };
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(payload.as_bytes());
        }
        if child.wait().map(|st| st.success()).unwrap_or(false) {
            return Some(m.id.clone());
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_maintainers_toml_and_enforces_signature_and_revocation() {
        let k_alice = [0x11u8; 32];
        let k_bob = [0x22u8; 32];
        let toml = format!(
            "# Team maintainers\nversion = \"1\"\n\n\
             [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"lead\"\npubkey = \"{}\"\n\n\
             [[maintainers]]\nid = \"bob\"\nname = \"Bob\"\nrole = \"maintainer\"\npubkey = \"{}\"\nrevoked_after = \"2026-05-01\"\n",
            format_test_ring_pubkey(&k_alice),
            format_test_ring_pubkey(&k_bob),
        );
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse maintainers.toml");
        assert_eq!(reg.maintainers.len(), 2);

        let stamp = blake3::hash(b"Enforce mTLS").to_hex().to_string();
        let sig_alice = sign_adr_test_ring("alice", &k_alice, "ADR-010", &stamp);
        assert_eq!(
            verify_adr_signature(&reg, "ADR-010", &stamp, &sig_alice, None, "2026-11-18T00:00:00Z"),
            Some("alice".to_string())
        );
        // UID tamper rejected:
        assert_eq!(
            verify_adr_signature(&reg, "ADR-999", &stamp, &sig_alice, None, "2026-11-18T00:00:00Z"),
            None
        );
        // Revoked key rejected after `revoked_after`:
        let sig_bob = sign_adr_test_ring("bob", &k_bob, "ADR-010", &stamp);
        assert_eq!(
            verify_adr_signature(&reg, "ADR-010", &stamp, &sig_bob, None, "2026-06-01T00:00:00Z"),
            None
        );
    }
}
