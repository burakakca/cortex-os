//! Team ADR maintainer registry (`_genesis/maintainers.toml`) parser and `SSHSIG` / deterministic
//! test-ring signature verifier (`D2`, zero external TOML/crypto crate dependencies).

#![forbid(unsafe_code)]

#[cfg(test)]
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

/// Maximum allowed length of the base64 public-key blob in `maintainers.toml`.
pub const MAX_SSH_PUBKEY_BLOB_LEN: usize = 4096;

/// Allowed OpenSSH public-key algorithms for `allowed_signers` verification.
const ALLOWED_SSH_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Canonical OpenSSH `SSHSIG` namespace (`ssh-keygen -Y sign/verify -n cortex-adr-v1`).
pub const CORTEX_SSHSIG_NAMESPACE: &str = "cortex-adr-v1";

/// Hermetic deterministic keyed-BLAKE3 test-ring public-key prefix for sandboxed unit tests.
#[cfg(test)]
pub const TEST_RING_PUBKEY_PREFIX: &str = "test-blake3-v1:";

/// Hermetic deterministic keyed-BLAKE3 signature prefix (`test-blake3-sig-v1:<id>:<64-hex>`).
#[cfg(test)]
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

fn has_forbidden_key_chars(pk: &str) -> bool {
    pk.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}')
            || (c.is_whitespace() && c != ' ')
    })
}

fn is_valid_base64_blob(blob: &str) -> bool {
    if blob.is_empty() || blob.len() > MAX_SSH_PUBKEY_BLOB_LEN {
        return false;
    }
    if !blob
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    let without_pad = blob.trim_end_matches('=');
    let pad_len = blob.len() - without_pad.len();
    !without_pad.is_empty() && pad_len <= 2 && !without_pad.contains('=')
}

/// Strictly parse an OpenSSH public key into canonical `(<key_type>, <base64_blob>)`,
/// rejecting newlines, NULs, tabs, control chars, OpenSSH options, unsupported key types,
/// and stripping any trailing comment field.
pub fn parse_canonical_ssh_pubkey(pk: &str) -> Option<(&str, &str)> {
    if has_forbidden_key_chars(pk) {
        return None;
    }
    let trimmed = pk.trim();
    let mut parts = trimmed.split(' ').filter(|s| !s.is_empty());
    let key_type = parts.next()?;
    let key_blob = parts.next()?;
    if !ALLOWED_SSH_KEY_TYPES.contains(&key_type) {
        return None;
    }
    if !is_valid_base64_blob(key_blob) {
        return None;
    }
    Some((key_type, key_blob))
}

fn is_valid_pubkey(pk: &str) -> bool {
    #[cfg(test)]
    {
        if parse_canonical_ssh_pubkey(pk).is_some() {
            return true;
        }
        if !has_forbidden_key_chars(pk)
            && let Some(hex) = pk.trim().strip_prefix(TEST_RING_PUBKEY_PREFIX)
        {
            return hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
        }
        false
    }
    #[cfg(not(test))]
    {
        parse_canonical_ssh_pubkey(pk).is_some()
    }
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
            let canonical_pk = match parse_canonical_ssh_pubkey(&pubkey) {
                Some((kt, kb)) => format!("{kt} {kb}"),
                None => pubkey.trim().to_string(),
            };
            out.push(MaintainerEntry {
                name: if name.is_empty() { id.clone() } else { name },
                role: if role.is_empty() {
                    "maintainer".to_string()
                } else {
                    role
                },
                id,
                pubkey: canonical_pk,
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

/// Walk up from `md_path.parent()` (up to 32 ancestors) to locate the enclosing Git repository
/// root (non-symlink `.git`), then load `_genesis/maintainers.toml` STRICTLY from that Git root.
/// Nested subdirectory `_genesis/maintainers.toml` files are never loaded, and paths outside any
/// Git repository return `Ok(None)`.
pub fn find_ancestor_maintainers_nofollow(md_path: &Path) -> io::Result<Option<MaintainersRegistry>> {
    let start = md_path.parent().unwrap_or_else(|| Path::new("."));
    let mut cursor: PathBuf = if start.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        start.to_path_buf()
    };

    let mut git_root: Option<PathBuf> = None;
    for _ in 0..32 {
        let dot_git = cursor.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git)
            && !meta.file_type().is_symlink()
            && (meta.file_type().is_dir() || meta.file_type().is_file())
        {
            git_root = Some(cursor);
            break;
        }
        if !cursor.pop() {
            break;
        }
    }

    let Some(root) = git_root else {
        return Ok(None);
    };
    MaintainersRegistry::load_from_workspace_nofollow(&root)
}

/// Canonical byte payload signed by `SSHSIG` (`ssh-keygen -Y sign`).
pub fn canonical_adr_signing_payload(uid: &str, stamped_blake3: &str) -> String {
    format!(
        "{CORTEX_SSHSIG_NAMESPACE}\nuid:{}\nstamped_blake3:{}\n",
        uid.trim(),
        stamped_blake3.trim().to_ascii_lowercase()
    )
}

#[cfg(test)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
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

#[cfg(test)]
pub fn format_test_ring_pubkey(key: &[u8; 32]) -> String {
    format!("{TEST_RING_PUBKEY_PREFIX}{}", hex_encode(key))
}

/// Deterministic keyed-BLAKE3 test-ring signer for hermetic `cortex-core` unit tests only.
#[cfg(test)]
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

    #[cfg(test)]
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
    let candidates: Vec<(&MaintainerEntry, &str, &str)> = registry
        .maintainers
        .iter()
        .filter_map(|m| {
            if !m.is_active_at(reference_iso)
                || !is_valid_maintainer_id(&m.id)
                || effective_hint.is_some_and(|h| m.id != h)
            {
                return None;
            }
            let (key_type, key_blob) = parse_canonical_ssh_pubkey(&m.pubkey)?;
            Some((m, key_type, key_blob))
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
    for (m, key_type, key_blob) in &candidates {
        allowed_body.push_str(&format!(
            "{} namespaces=\"{CORTEX_SSHSIG_NAMESPACE}\" {key_type} {key_blob}\n",
            m.id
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

    for (m, _, _) in candidates {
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

    fn gen_ephemeral_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
        let priv_path = dir.join(name);
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "alice@example.com", "-f"])
            .arg(&priv_path)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success(), "ssh-keygen failed");
        let pub_raw = fs::read_to_string(priv_path.with_extension("pub")).expect("read .pub");
        (priv_path, pub_raw.trim().to_string())
    }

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
        assert_eq!(
            verify_adr_signature(&reg, "ADR-999", &stamp, &sig_alice, None, "2026-11-18T00:00:00Z"),
            None
        );
        let sig_bob = sign_adr_test_ring("bob", &k_bob, "ADR-010", &stamp);
        assert_eq!(
            verify_adr_signature(&reg, "ADR-010", &stamp, &sig_bob, None, "2026-06-01T00:00:00Z"),
            None
        );
    }

    #[test]
    fn rejects_allowed_signers_injection_and_verifies_real_ed25519_with_comment_stripped() {
        let tmp = std::env::temp_dir().join(format!("cx_maint_31_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        let (priv_path, pub_with_comment) = gen_ephemeral_ed25519(&tmp, "id_ed25519");

        // Canonical parser strips trailing comment cleanly.
        let (kt, kb) = parse_canonical_ssh_pubkey(&pub_with_comment).expect("valid ed25519");
        assert_eq!(kt, "ssh-ed25519");
        assert!(!kb.contains(' '));

        // Reject newline, CR, NUL, tab, option-prefix, unsupported alg, invalid base64, oversized blob.
        let oversized = format!("ssh-ed25519 {}", "A".repeat(MAX_SSH_PUBKEY_BLOB_LEN + 4));
        for bad in [
            format!("{kt} {kb}\nattacker namespaces=\"cortex-adr-v1\" {kt} {kb}"),
            format!("{kt} {kb}\rattacker"),
            format!("{kt} {kb}\0evil"),
            format!("{kt}\t{kb}"),
            format!("cert-authority {kt} {kb}"),
            format!("namespaces=\"*\" {kt} {kb}"),
            format!("ssh-rsa {kb}"),
            format!("ecdsa-sha2-evil {kb}"),
            "ssh-ed25519 not!valid*base64".to_string(),
            "ssh-ed25519 AAAA===bad".to_string(),
            "ssh-ed25519".to_string(),
            oversized,
        ] {
            assert!(
                parse_canonical_ssh_pubkey(&bad).is_none(),
                "must reject malformed/injected pubkey: `{bad:?}`"
            );
            let escaped = bad.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
            let toml = format!("[[maintainers]]\nid = \"mallory\"\npubkey = \"{escaped}\"\n");
            assert!(
                MaintainersRegistry::from_toml_str(&toml).is_err(),
                "from_toml_str must reject `{bad:?}`"
            );
        }

        // Valid real Ed25519 key with comment parses canonically (comment stripped) & verifies SSHSIG.
        let toml = format!("[[maintainers]]\nid = \"alice\"\npubkey = \"{pub_with_comment}\"\n");
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("valid registry");
        assert_eq!(reg.maintainers[0].pubkey, format!("{kt} {kb}"));

        let stamp = blake3::hash(b"Real Ed25519 ADR").to_hex().to_string();
        let sig = sign_adr_ssh_keygen(&priv_path, "ADR-031", &stamp).expect("ssh-keygen sign");
        assert_eq!(
            verify_adr_signature(&reg, "ADR-031", &stamp, &sig, Some("alice"), "2026-11-23T00:00:00Z"),
            Some("alice".to_string())
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn find_ancestor_maintainers_loads_strictly_from_git_root_only() {
        let tmp = std::env::temp_dir().join(format!("cx_maint_24_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let repo = tmp.join("repo");
        fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
        fs::create_dir_all(repo.join("docs/_genesis")).expect("mkdir nested _genesis");
        fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");

        let k_root = [0x11u8; 32];
        let k_nested = [0x99u8; 32];
        fs::write(
            repo.join("docs/_genesis/maintainers.toml"),
            format!("[[maintainers]]\nid = \"evil-nested\"\npubkey = \"{}\"\n", format_test_ring_pubkey(&k_nested)),
        )
        .expect("write nested");
        let md_path = repo.join("docs/adr/001.md");
        fs::write(&md_path, "# ADR\n").expect("write md");

        // Without root _genesis/maintainers.toml, nested docs/_genesis/maintainers.toml MUST be ignored!
        assert!(
            find_ancestor_maintainers_nofollow(&md_path)
                .expect("lookup without root")
                .is_none()
        );

        // With root _genesis/maintainers.toml, strictly root is returned (never nested).
        fs::create_dir_all(repo.join("_genesis")).expect("mkdir root _genesis");
        fs::write(
            repo.join("_genesis/maintainers.toml"),
            format!("[[maintainers]]\nid = \"root-lead\"\npubkey = \"{}\"\n", format_test_ring_pubkey(&k_root)),
        )
        .expect("write root");
        let reg = find_ancestor_maintainers_nofollow(&md_path)
            .expect("lookup with root")
            .expect("root registry");
        assert_eq!(reg.maintainers.len(), 1);
        assert_eq!(reg.maintainers[0].id, "root-lead");

        // Outside any Git repository, return Ok(None).
        let non_git = tmp.join("non_git");
        fs::create_dir_all(non_git.join("_genesis")).expect("mkdir non_git _genesis");
        fs::create_dir_all(non_git.join("docs")).expect("mkdir non_git docs");
        fs::write(
            non_git.join("_genesis/maintainers.toml"),
            format!("[[maintainers]]\nid = \"stray\"\npubkey = \"{}\"\n", format_test_ring_pubkey(&k_nested)),
        )
        .expect("write stray");
        assert!(
            find_ancestor_maintainers_nofollow(&non_git.join("docs/001.md"))
                .expect("non-git lookup")
                .is_none()
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
