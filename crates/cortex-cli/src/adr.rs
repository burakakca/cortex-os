//! `cortex adr stamp --staged`: Partial-staging-protected (`git diff --name-only` vs
//! `git diff --cached --name-only`), `O_NOFOLLOW | O_NONBLOCK` verified ADR frontmatter stamper
//! (`AC-02.3`, Mimari §4.5).

#![forbid(unsafe_code)]

use crate::ipc::current_euid;
use cortex_core::{AdrSignatureEntry, SignatureDecision};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const ADR_O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
const ADR_O_NONBLOCK: i32 = libc::O_NONBLOCK;

pub const MAX_ADR_FILE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StampedAdrItem {
    pub relative_path: String,
    pub uid: String,
    pub body_blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdrStampReport {
    pub stamped: Vec<StampedAdrItem>,
}

fn run_git_lines(workspace_root: &Path, args: &[&str]) -> io::Result<Vec<String>> {
    let out = Command::new("git")
        .current_dir(workspace_root)
        .args(args)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::other(format!(
            "git {} failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8(out.stdout).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "git output contained invalid UTF-8",
        )
    })?;
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

pub(crate) fn verify_safe_relative_md_path(rel: &str) -> io::Result<&Path> {
    let p = Path::new(rel);
    if p.is_absolute()
        || p.components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("ADR path contains forbidden traversal component: {rel}"),
        ));
    }
    if !p
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ADR path is not a .md file: {rel}"),
        ));
    }
    Ok(p)
}

pub(crate) fn resolve_workspace_relative_md_path(
    workspace_root: &Path,
    target: &Path,
) -> io::Result<PathBuf> {
    let rel_path = if target.is_absolute() {
        let canon_ws = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
        target
            .strip_prefix(workspace_root)
            .or_else(|_| target.strip_prefix(&canon_ws))
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "ADR path `{}` lies outside workspace `{}`",
                        target.display(),
                        workspace_root.display()
                    ),
                )
            })?
    } else {
        target
    };
    let rel_str = rel_path.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "ADR path is not valid UTF-8")
    })?;
    verify_safe_relative_md_path(rel_str)?;
    Ok(rel_path.to_path_buf())
}

pub(crate) fn read_regular_file_nofollow(workspace_root: &Path, rel_path: &Path) -> io::Result<String> {
    let euid = current_euid();
    let ws_meta = fs::symlink_metadata(workspace_root)?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() || ws_meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workspace root failed symlink/ownership check",
        ));
    }

    let comps: Vec<_> = rel_path.components().collect();
    let mut cur = workspace_root.to_path_buf();
    for comp in &comps[..comps.len().saturating_sub(1)] {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("ADR ancestor directory is symlink or foreign UID: {}", cur.display()),
            ));
        }
    }
    let full_path = cur.join(comps[comps.len() - 1]);

    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(ADR_O_NOFOLLOW | ADR_O_NONBLOCK);
    let mut file = opts.open(&full_path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("ADR target is not an owned regular file: {}", full_path.display()),
        ));
    }
    if meta.len() as usize > MAX_ADR_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR file exceeds 512 KiB safety bound",
        ));
    }

    let mut buf = Vec::with_capacity(meta.len() as usize);
    (&mut file)
        .take((MAX_ADR_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_ADR_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR file exceeds 512 KiB safety bound",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR markdown file contains invalid UTF-8",
        )
    })
}

pub(crate) fn write_regular_file_atomic_nofollow(
    workspace_root: &Path,
    rel_path: &Path,
    content: &str,
) -> io::Result<()> {
    let full_path = workspace_root.join(rel_path);
    let parent = full_path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "ADR path missing parent directory")
    })?;
    let stem = full_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("adr.md");
    let tmp_path = parent.join(format!(".{stem}.cortex-stamp.{}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(ADR_O_NOFOLLOW);
    {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &full_path)
}

/// Split optional `--- ... ---` YAML frontmatter from Markdown body.
pub fn split_markdown_frontmatter(raw: &str) -> (Option<&str>, &str) {
    let normalized = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let Some(after_open) = normalized
        .strip_prefix("---\n")
        .or_else(|| normalized.strip_prefix("---\r\n"))
    else {
        return (None, normalized);
    };

    let mut offset = 0usize;
    for line in after_open.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == "---" {
            let fm = &after_open[..offset];
            let body = &after_open[offset + line.len()..];
            return (Some(fm), body);
        }
        offset += line.len();
    }
    (None, normalized)
}

fn derive_default_adr_uid(rel_path: &str) -> String {
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("adr");
    let sanitized: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("ADR-{}", sanitized.trim_matches('-'))
}

fn validate_signing_key_nofollow(key_path: &Path) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.read(true).custom_flags(ADR_O_NOFOLLOW | ADR_O_NONBLOCK);
    let f = opts.open(key_path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("signing key path is not a regular file: {}", key_path.display()),
        ));
    }
    Ok(())
}

fn compute_optional_adr_signature(
    uid: &str,
    body_hash: &str,
    _signer: Option<&str>,
    sign_key: Option<&Path>,
) -> io::Result<Option<String>> {
    let Some(key_path) = sign_key else {
        return Ok(None);
    };
    validate_signing_key_nofollow(key_path)?;
    cortex_core::sign_adr_ssh_keygen(key_path, uid, body_hash).map(Some)
}

fn compute_adr_veto_signature(
    uid: &str,
    bound_digest: &str,
    sign_key: &Path,
) -> io::Result<String> {
    validate_signing_key_nofollow(sign_key)?;
    cortex_core::sign_adr_veto_sshsig(sign_key, uid, bound_digest)
}

fn yaml_quote_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn is_plain_yaml_safe(s: &str) -> bool {
    if s.is_empty() || s.trim() != s {
        return false;
    }
    if s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\n' | '\r'
                    | '\t'
                    | '"'
                    | '\''
                    | '\\'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '*'
                    | '?'
                    | '#'
                    | '&'
                    | '!'
                    | '|'
                    | '>'
                    | '%'
                    | '`'
                    | ','
            )
    }) {
        return false;
    }
    if s.starts_with(['-', ':', '@']) || s.contains(": ") || s.ends_with(':') {
        return false;
    }
    let low = s.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off"
    ) {
        return false;
    }
    if s.parse::<i64>().is_ok() || s.parse::<u64>().is_ok() || s.parse::<f64>().is_ok() {
        return false;
    }
    true
}

fn format_yaml_key(val: &serde_yaml::Value) -> io::Result<String> {
    match val {
        serde_yaml::Value::String(s) => {
            if is_plain_yaml_safe(s) {
                Ok(s.clone())
            } else {
                Ok(yaml_quote_str(s))
            }
        }
        serde_yaml::Value::Number(n) => Ok(n.to_string()),
        serde_yaml::Value::Bool(b) => Ok(b.to_string()),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported non-scalar YAML frontmatter key: {other:?}"),
        )),
    }
}

fn emit_yaml_inline_scalar(out: &mut String, val: &serde_yaml::Value, block_indent: usize) -> io::Result<()> {
    match val {
        serde_yaml::Value::Null => out.push_str("null\n"),
        serde_yaml::Value::Bool(b) => {
            out.push_str(if *b { "true\n" } else { "false\n" });
        }
        serde_yaml::Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push('\n');
        }
        serde_yaml::Value::String(s) => {
            if s.contains('\n') {
                out.push_str("|-\n");
                let pad = " ".repeat(block_indent);
                for line in s.trim_end_matches('\n').split('\n') {
                    out.push_str(&pad);
                    out.push_str(line.trim_end_matches('\r'));
                    out.push('\n');
                }
            } else if is_plain_yaml_safe(s) {
                out.push_str(s);
                out.push('\n');
            } else {
                out.push_str(&yaml_quote_str(s));
                out.push('\n');
            }
        }
        serde_yaml::Value::Sequence(seq) if seq.is_empty() => out.push_str("[]\n"),
        serde_yaml::Value::Mapping(m) if m.is_empty() => out.push_str("{}\n"),
        serde_yaml::Value::Tagged(t) => emit_yaml_inline_scalar(out, &t.value, block_indent)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected scalar YAML value",
            ));
        }
    }
    Ok(())
}

fn emit_yaml_kv(
    out: &mut String,
    key: &serde_yaml::Value,
    val: &serde_yaml::Value,
    prefix: &str,
    val_indent: usize,
) -> io::Result<()> {
    let k = format_yaml_key(key)?;
    match val {
        serde_yaml::Value::Sequence(seq) if !seq.is_empty() => {
            out.push_str(prefix);
            out.push_str(&k);
            out.push_str(":\n");
            emit_yaml_sequence(out, seq, val_indent + 2)?;
        }
        serde_yaml::Value::Mapping(m) if !m.is_empty() => {
            out.push_str(prefix);
            out.push_str(&k);
            out.push_str(":\n");
            emit_yaml_mapping(out, m, val_indent + 2)?;
        }
        serde_yaml::Value::Tagged(t) => emit_yaml_kv(out, key, &t.value, prefix, val_indent)?,
        scalar => {
            out.push_str(prefix);
            out.push_str(&k);
            out.push_str(": ");
            emit_yaml_inline_scalar(out, scalar, val_indent + 2)?;
        }
    }
    Ok(())
}

fn emit_yaml_sequence(
    out: &mut String,
    seq: &[serde_yaml::Value],
    seq_indent: usize,
) -> io::Result<()> {
    let item_prefix = format!("{}- ", " ".repeat(seq_indent));
    let prop_indent = seq_indent + 2;
    let prop_prefix = " ".repeat(prop_indent);
    for item in seq {
        match item {
            serde_yaml::Value::Mapping(m) if !m.is_empty() => {
                for (idx, (k, v)) in m.iter().enumerate() {
                    let pfx = if idx == 0 {
                        item_prefix.as_str()
                    } else {
                        prop_prefix.as_str()
                    };
                    emit_yaml_kv(out, k, v, pfx, prop_indent)?;
                }
            }
            serde_yaml::Value::Sequence(nested) if !nested.is_empty() => {
                out.push_str(&" ".repeat(seq_indent));
                out.push_str("-\n");
                emit_yaml_sequence(out, nested, prop_indent)?;
            }
            serde_yaml::Value::Tagged(t) => {
                emit_yaml_sequence(out, std::slice::from_ref(&t.value), seq_indent)?;
            }
            scalar => {
                out.push_str(&item_prefix);
                emit_yaml_inline_scalar(out, scalar, prop_indent)?;
            }
        }
    }
    Ok(())
}

fn emit_yaml_mapping(
    out: &mut String,
    map: &serde_yaml::Mapping,
    indent: usize,
) -> io::Result<()> {
    let prefix = " ".repeat(indent);
    for (k, v) in map {
        emit_yaml_kv(out, k, v, &prefix, indent)?;
    }
    Ok(())
}

/// Serialize a frontmatter mapping into deterministic YAML strictly compatible with both
/// `cortex_core::yaml_lite` (2-space indented block sequences `- signer: ...` and `|-` scalars)
/// and standard YAML 1.2 parsers.
fn render_frontmatter_yaml_lite_compatible(map: &serde_yaml::Mapping) -> io::Result<String> {
    let mut out = String::new();
    emit_yaml_mapping(&mut out, map, 0)?;
    Ok(out.trim_end().to_string())
}

fn adr_sig_entry_to_yaml(entry: &AdrSignatureEntry) -> serde_yaml::Value {
    let mut m = serde_yaml::Mapping::new();
    m.insert(
        serde_yaml::Value::String("signer".to_string()),
        serde_yaml::Value::String(entry.signer.trim().to_string()),
    );
    m.insert(
        serde_yaml::Value::String("decision".to_string()),
        serde_yaml::Value::String(entry.decision.as_str().to_string()),
    );
    m.insert(
        serde_yaml::Value::String("sig".to_string()),
        serde_yaml::Value::String(entry.sig.trim().to_string()),
    );
    if let Some(ref ts) = entry.signed_at
        && !ts.trim().is_empty()
    {
        m.insert(
            serde_yaml::Value::String("signed_at".to_string()),
            serde_yaml::Value::String(ts.trim().to_string()),
        );
    }
    if let Some(ref reason) = entry.reason
        && !reason.trim().is_empty()
    {
        m.insert(
            serde_yaml::Value::String("reason".to_string()),
            serde_yaml::Value::String(reason.trim().to_string()),
        );
    }
    serde_yaml::Value::Mapping(m)
}

fn upsert_signature_entry(sigs: &mut Vec<AdrSignatureEntry>, entry: AdrSignatureEntry) {
    let target_signer = entry.signer.trim().to_string();
    let mut replaced_idx: Option<usize> = None;
    for (i, existing) in sigs.iter_mut().enumerate() {
        if existing.signer.trim() == target_signer {
            *existing = entry.clone();
            replaced_idx = Some(i);
            break;
        }
    }
    if let Some(keep_i) = replaced_idx {
        let mut idx = 0usize;
        sigs.retain(|e| {
            let keep = idx == keep_i || e.signer.trim() != target_signer;
            idx += 1;
            keep
        });
    } else {
        sigs.push(entry);
    }
}

fn strip_signature_keys(map: &mut serde_yaml::Mapping) {
    for k in ["cortex_sig", "cortex_signer", "cortex_sigs"] {
        map.remove(serde_yaml::Value::String(k.to_string()));
    }
}

fn compute_bound_digest_for_map(
    map: &serde_yaml::Mapping,
    canonical_body: &str,
    body_hash: &str,
) -> io::Result<String> {
    let mut unsigned_map = map.clone();
    strip_signature_keys(&mut unsigned_map);
    let unsigned_yaml = render_frontmatter_yaml_lite_compatible(&unsigned_map)?;
    let unsigned_rendered = format!("---\n{unsigned_yaml}\n---\n\n{canonical_body}\n");
    let unsigned_parsed = cortex_core::parse_markdown_adr(&unsigned_rendered)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(cortex_core::adr_frontmatter_signing_digest(
        &unsigned_parsed.frontmatter,
        body_hash,
    ))
}

struct ExistingSignaturesState {
    sigs: Vec<AdrSignatureEntry>,
    anonymous_legacy_sig: Option<String>,
}

fn extract_preserved_signatures(
    raw: &str,
    prev_map: &serde_yaml::Mapping,
    uid: &str,
    body_hash: &str,
    new_bound_digest: &str,
) -> ExistingSignaturesState {
    let Ok(prev_parsed) = cortex_core::parse_markdown_adr(raw) else {
        return ExistingSignaturesState {
            sigs: Vec::new(),
            anonymous_legacy_sig: None,
        };
    };
    let prev_fm = prev_parsed.frontmatter;
    let prev_uid_matches = prev_fm
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none_or(|prev_uid| prev_uid == uid);
    let prev_stamp_opt = prev_fm
        .stamped_blake3
        .as_deref()
        .or(prev_fm.cortex_stamp.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let prev_recorded_bound = prev_map
        .get(serde_yaml::Value::String("cortex_bound_blake3".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let bound_matches = match prev_recorded_bound.as_deref() {
        Some(recorded) => recorded == new_bound_digest,
        None => prev_stamp_opt.as_deref().is_some_and(|st| {
            cortex_core::adr_frontmatter_signing_digest(&prev_fm, st) == new_bound_digest
        }),
    };
    let digest_unchanged =
        prev_uid_matches && prev_stamp_opt.as_deref() == Some(body_hash) && bound_matches;
    if !digest_unchanged {
        return ExistingSignaturesState {
            sigs: Vec::new(),
            anonymous_legacy_sig: None,
        };
    }

    let mut sigs = prev_fm.cortex_sigs;
    let mut anonymous_legacy_sig = None;
    if let Some(legacy_sig) = prev_fm
        .cortex_sig
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(legacy_signer) = prev_fm
            .cortex_signer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !sigs.iter().any(|e| e.signer.trim() == legacy_signer) {
                sigs.insert(
                    0,
                    AdrSignatureEntry {
                        signer: legacy_signer.to_string(),
                        sig: legacy_sig.to_string(),
                        decision: SignatureDecision::Approve,
                        signed_at: prev_fm.stamped_at.clone(),
                        reason: None,
                    },
                );
            }
        } else {
            anonymous_legacy_sig = Some(legacy_sig.to_string());
        }
    }

    ExistingSignaturesState {
        sigs,
        anonymous_legacy_sig,
    }
}

/// Apply or refresh deterministic `HUMAN_VERIFIED` ADR frontmatter and `stamped_blake3` digest.
pub fn stamp_markdown_document(raw: &str, rel_path: &str, now_iso: &str) -> io::Result<(String, String, String)> {
    stamp_markdown_document_with_sig(raw, rel_path, now_iso, None, None)
}

/// Apply or refresh `HUMAN_VERIFIED` ADR frontmatter, `stamped_blake3`, and optional multi-sig
/// `cortex_sigs` co-signature (`ADR-0004`).
///
/// - If existing `stamped_blake3` and `adr_frontmatter_signing_digest` (`path_globs` + `risk_tags`)
///   match, preserves existing signatures (migrating legacy `cortex_sig`/`cortex_signer` cleanly
///   into `cortex_sigs` without breaking existing signers) and idempotently upserts the caller's
///   entry keyed by `signer`.
/// - If body or bound frontmatter changed, clears all stale signatures atomically before stamping.
pub fn stamp_markdown_document_with_sig(
    raw: &str,
    rel_path: &str,
    now_iso: &str,
    signer: Option<&str>,
    sign_key: Option<&Path>,
) -> io::Result<(String, String, String)> {
    let (fm_opt, body) = split_markdown_frontmatter(raw);
    let canonical_body = body.trim();
    let body_hash = blake3::hash(canonical_body.as_bytes()).to_hex().to_string();

    let mut map: serde_yaml::Mapping = match fm_opt {
        Some(fm_str) if !fm_str.trim().is_empty() => serde_yaml::from_str(fm_str).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid YAML frontmatter in {rel_path}: {e}"),
            )
        })?,
        _ => serde_yaml::Mapping::new(),
    };

    let uid_key = serde_yaml::Value::String("uid".to_string());
    let uid = map
        .get(&uid_key)
        .and_then(serde_yaml::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_default_adr_uid(rel_path));

    map.insert(uid_key, serde_yaml::Value::String(uid.clone()));
    map.insert(
        serde_yaml::Value::String("epistemic_status".to_string()),
        serde_yaml::Value::String("HUMAN_VERIFIED".to_string()),
    );
    if !map.contains_key(serde_yaml::Value::String("reversibility".to_string())) {
        map.insert(
            serde_yaml::Value::String("reversibility".to_string()),
            serde_yaml::Value::String("one_way_door".to_string()),
        );
    }
    if !map.contains_key(serde_yaml::Value::String("sensitivity".to_string())) {
        map.insert(
            serde_yaml::Value::String("sensitivity".to_string()),
            serde_yaml::Value::String("shareable".to_string()),
        );
    }
    map.insert(
        serde_yaml::Value::String("cortex_stamp".to_string()),
        serde_yaml::Value::String(body_hash.clone()),
    );
    map.insert(
        serde_yaml::Value::String("stamped_blake3".to_string()),
        serde_yaml::Value::String(body_hash.clone()),
    );
    map.insert(
        serde_yaml::Value::String("stamped_at".to_string()),
        serde_yaml::Value::String(now_iso.to_string()),
    );

    let bound_digest = compute_bound_digest_for_map(&map, canonical_body, &body_hash)?;
    let mut preserved = extract_preserved_signatures(raw, &map, &uid, &body_hash, &bound_digest);
    map.insert(
        serde_yaml::Value::String("cortex_bound_blake3".to_string()),
        serde_yaml::Value::String(bound_digest.clone()),
    );

    strip_signature_keys(&mut map);
    let signer_clean = signer.map(str::trim).filter(|s| !s.is_empty());

    if let Some(sig) = compute_optional_adr_signature(&uid, &bound_digest, signer_clean, sign_key)? {
        if let Some(s_id) = signer_clean {
            upsert_signature_entry(
                &mut preserved.sigs,
                AdrSignatureEntry {
                    signer: s_id.to_string(),
                    sig,
                    decision: SignatureDecision::Approve,
                    signed_at: Some(now_iso.to_string()),
                    reason: None,
                },
            );
        } else {
            // Anonymous `--sign-key` without `--signer`: retain legacy scalar `cortex_sig`.
            preserved.anonymous_legacy_sig = Some(sig);
        }
    } else if let Some(s_id) = signer_clean
        && preserved.sigs.is_empty()
        && preserved.anonymous_legacy_sig.is_none()
    {
        map.insert(
            serde_yaml::Value::String("cortex_signer".to_string()),
            serde_yaml::Value::String(s_id.to_string()),
        );
    }

    if let Some(anon_sig) = preserved.anonymous_legacy_sig {
        map.insert(
            serde_yaml::Value::String("cortex_sig".to_string()),
            serde_yaml::Value::String(anon_sig),
        );
    }
    if !preserved.sigs.is_empty() {
        let seq = preserved
            .sigs
            .iter()
            .map(adr_sig_entry_to_yaml)
            .collect::<Vec<_>>();
        map.insert(
            serde_yaml::Value::String("cortex_sigs".to_string()),
            serde_yaml::Value::Sequence(seq),
        );
    }

    let clean_yaml = render_frontmatter_yaml_lite_compatible(&map)?;
    let rendered = format!("---\n{clean_yaml}\n---\n\n{canonical_body}\n");
    cortex_core::parse_markdown_adr(&rendered)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((rendered, uid, body_hash))
}

/// Sign and attach a domain-separated `cortex-adr-veto-v1` veto entry (`decision: veto`) to an ADR
/// Markdown document (`ADR-0004`).
///
/// Preserves existing valid signatures when `stamped_blake3` and `adr_frontmatter_signing_digest`
/// match (clearing stale signatures atomically if content/bound metadata changed) and idempotently
/// upserts the caller's veto entry in `cortex_sigs` keyed by `signer`. Does NOT upgrade a
/// `PROVISIONAL` document to `HUMAN_VERIFIED`.
pub fn veto_markdown_document(
    raw: &str,
    rel_path: &str,
    now_iso: &str,
    signer: &str,
    sign_key: &Path,
    reason: Option<&str>,
) -> io::Result<(String, String, String, String)> {
    let signer_clean = signer.trim();
    if signer_clean.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "veto signer ID must not be empty",
        ));
    }
    let (fm_opt, body) = split_markdown_frontmatter(raw);
    let canonical_body = body.trim();
    let body_hash = blake3::hash(canonical_body.as_bytes()).to_hex().to_string();

    let mut map: serde_yaml::Mapping = match fm_opt {
        Some(fm_str) if !fm_str.trim().is_empty() => serde_yaml::from_str(fm_str).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid YAML frontmatter in {rel_path}: {e}"),
            )
        })?,
        _ => serde_yaml::Mapping::new(),
    };

    let uid_key = serde_yaml::Value::String("uid".to_string());
    let uid = map
        .get(&uid_key)
        .and_then(serde_yaml::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_default_adr_uid(rel_path));
    map.insert(uid_key, serde_yaml::Value::String(uid.clone()));

    let epistemic_key = serde_yaml::Value::String("epistemic_status".to_string());
    if !map.contains_key(&epistemic_key) {
        map.insert(
            epistemic_key,
            serde_yaml::Value::String("PROVISIONAL".to_string()),
        );
    }
    map.insert(
        serde_yaml::Value::String("cortex_stamp".to_string()),
        serde_yaml::Value::String(body_hash.clone()),
    );
    map.insert(
        serde_yaml::Value::String("stamped_blake3".to_string()),
        serde_yaml::Value::String(body_hash.clone()),
    );
    map.insert(
        serde_yaml::Value::String("stamped_at".to_string()),
        serde_yaml::Value::String(now_iso.to_string()),
    );

    let bound_digest = compute_bound_digest_for_map(&map, canonical_body, &body_hash)?;
    let mut preserved = extract_preserved_signatures(raw, &map, &uid, &body_hash, &bound_digest);
    map.insert(
        serde_yaml::Value::String("cortex_bound_blake3".to_string()),
        serde_yaml::Value::String(bound_digest.clone()),
    );

    strip_signature_keys(&mut map);
    let sig = compute_adr_veto_signature(&uid, &bound_digest, sign_key)?;
    upsert_signature_entry(
        &mut preserved.sigs,
        AdrSignatureEntry {
            signer: signer_clean.to_string(),
            sig: sig.clone(),
            decision: SignatureDecision::Veto,
            signed_at: Some(now_iso.to_string()),
            reason: reason
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .map(ToOwned::to_owned),
        },
    );

    if let Some(anon_sig) = preserved.anonymous_legacy_sig {
        map.insert(
            serde_yaml::Value::String("cortex_sig".to_string()),
            serde_yaml::Value::String(anon_sig),
        );
    }
    let seq = preserved
        .sigs
        .iter()
        .map(adr_sig_entry_to_yaml)
        .collect::<Vec<_>>();
    map.insert(
        serde_yaml::Value::String("cortex_sigs".to_string()),
        serde_yaml::Value::Sequence(seq),
    );

    let clean_yaml = render_frontmatter_yaml_lite_compatible(&map)?;
    let rendered = format!("---\n{clean_yaml}\n---\n\n{canonical_body}\n");
    cortex_core::parse_markdown_adr(&rendered)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((rendered, uid, body_hash, sig))
}

/// Idempotently add `superseded_uid` to an ADR document's YAML `supersedes:` list (`DF-08`).
///
/// Preserves the Markdown body and existing `supersedes` entries. Because `supersedes` is
/// cryptographically bound into `adr_frontmatter_bound_digest`, adding a new entry atomically
/// clears any stale signature fields (`cortex_sig`, `cortex_signer`, `cortex_sigs`,
/// `cortex_bound_blake3`) so callers must re-sign; an idempotent no-op leaves valid signatures
/// untouched. Returns `(rendered, changed)` where `changed == false` if already listed.
pub fn update_adr_supersedes_frontmatter(
    raw: &str,
    superseded_uid: &str,
) -> io::Result<(String, bool)> {
    let target_uid = superseded_uid.trim();
    if target_uid.is_empty()
        || target_uid.bytes().any(|b| b == 0)
        || target_uid.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "superseded UID must be a non-empty valid identifier",
        ));
    }

    let (fm_opt, body) = split_markdown_frontmatter(raw);
    let canonical_body = body.trim();
    let mut map: serde_yaml::Mapping = match fm_opt {
        Some(fm_str) if !fm_str.trim().is_empty() => serde_yaml::from_str(fm_str).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid YAML frontmatter: {e}"),
            )
        })?,
        _ => serde_yaml::Mapping::new(),
    };

    if let Some(self_uid) = map
        .get(serde_yaml::Value::String("uid".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim)
        && !self_uid.is_empty()
        && self_uid == target_uid
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ADR `{self_uid}` cannot supersede itself"),
        ));
    }

    let supersedes_key = serde_yaml::Value::String("supersedes".to_string());
    let mut list: Vec<String> = match map.get(&supersedes_key) {
        None | Some(serde_yaml::Value::Null) => Vec::new(),
        Some(serde_yaml::Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Vec::new()
            } else {
                vec![t.to_string()]
            }
        }
        Some(serde_yaml::Value::Sequence(seq)) => {
            let mut out = Vec::with_capacity(seq.len());
            for item in seq {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                    && !out.iter().any(|existing| existing == s)
                {
                    out.push(s.to_string());
                }
            }
            out
        }
        Some(other) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid `supersedes` frontmatter type: {other:?}"),
            ));
        }
    };

    if list.iter().any(|u| u == target_uid) {
        return Ok((raw.to_string(), false));
    }
    list.push(target_uid.to_string());

    let seq_vals = list
        .into_iter()
        .map(serde_yaml::Value::String)
        .collect::<Vec<_>>();
    map.insert(supersedes_key, serde_yaml::Value::Sequence(seq_vals));

    // `supersedes` is cryptographically bound into `adr_frontmatter_bound_digest`; clear any stale
    // signature fields atomically whenever a new entry is added so callers must re-sign (`ADR-0004`).
    strip_signature_keys(&mut map);
    map.remove(serde_yaml::Value::String("cortex_bound_blake3".to_string()));

    let clean_yaml = render_frontmatter_yaml_lite_compatible(&map)?;
    let rendered = format!("---\n{clean_yaml}\n---\n\n{canonical_body}\n");
    cortex_core::parse_markdown_adr(&rendered)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((rendered, true))
}

/// Idempotently add `superseded_uid` to `supersedes:` in a workspace ADR file via `O_NOFOLLOW`
/// atomic rename (`DF-08`).
pub fn add_supersedes_to_adr_file_nofollow(
    workspace_root: &Path,
    rel_path: &Path,
    superseded_uid: &str,
) -> io::Result<bool> {
    let raw = read_regular_file_nofollow(workspace_root, rel_path)?;
    let (updated, changed) = update_adr_supersedes_frontmatter(&raw, superseded_uid)?;
    if changed {
        write_regular_file_atomic_nofollow(workspace_root, rel_path, &updated)?;
    }
    Ok(changed)
}

pub(crate) fn collect_staged_md_files(
    workspace_root: &Path,
    cmd_hint: &str,
) -> io::Result<Vec<String>> {
    let staged_all = run_git_lines(
        workspace_root,
        &["diff", "--cached", "--name-only", "--diff-filter=ACMR"],
    )?;
    let unstaged_set: BTreeSet<String> =
        run_git_lines(workspace_root, &["diff", "--name-only"])?
            .into_iter()
            .collect();

    let staged_md: Vec<String> = staged_all
        .into_iter()
        .filter(|p| {
            Path::new(p)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        })
        .collect();

    if staged_md.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "NO_STAGED_ADR_FILES: stage one or more .md ADR files with `git add` before running `{cmd_hint}`"
            ),
        ));
    }

    let partially_staged: Vec<&str> = staged_md
        .iter()
        .map(String::as_str)
        .filter(|rel| unstaged_set.contains(*rel))
        .collect();
    if !partially_staged.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "PARTIAL_STAGING_DETECTED: refusing to stamp partially-staged .md files with unstaged working-tree edits ({}); stage or stash working-tree hunks first",
                partially_staged.join(", ")
            ),
        ));
    }

    Ok(staged_md)
}

pub(crate) fn git_add_relative_path(workspace_root: &Path, rel_str: &str) -> io::Result<()> {
    let _ = run_git_lines(workspace_root, &["add", "--", rel_str])?;
    Ok(())
}

/// Stamp staged `.md` ADR files inside `workspace_root`, aborting cleanly if ANY staged `.md`
/// file also has unstaged working-tree edits (`git add -p` partial staging guard).
pub fn stamp_staged_adr_files(workspace_root: &Path, now_iso: &str) -> io::Result<AdrStampReport> {
    stamp_staged_adr_files_with_sig(workspace_root, now_iso, None, None)
}

/// Stamp staged `.md` ADR files with optional `--signer` / `--sign-key` signature attachment.
pub fn stamp_staged_adr_files_with_sig(
    workspace_root: &Path,
    now_iso: &str,
    signer: Option<&str>,
    sign_key: Option<&Path>,
) -> io::Result<AdrStampReport> {
    let staged_md = collect_staged_md_files(workspace_root, "cortex adr stamp --staged")?;

    let mut items = Vec::with_capacity(staged_md.len());
    for rel_str in &staged_md {
        let rel_path = verify_safe_relative_md_path(rel_str)?;
        let raw = read_regular_file_nofollow(workspace_root, rel_path)?;
        let (stamped_doc, uid, body_blake3) =
            stamp_markdown_document_with_sig(&raw, rel_str, now_iso, signer, sign_key)?;
        write_regular_file_atomic_nofollow(workspace_root, rel_path, &stamped_doc)?;
        git_add_relative_path(workspace_root, rel_str)?;
        items.push(StampedAdrItem {
            relative_path: rel_str.clone(),
            uid,
            body_blake3,
        });
    }

    Ok(AdrStampReport { stamped: items })
}

/// Sign and attach a domain-separated `cortex-adr-veto-v1` veto to a single ADR file inside
/// `workspace_root` via `O_NOFOLLOW` atomic write (`ADR-0004`).
pub fn veto_adr_file_nofollow(
    workspace_root: &Path,
    rel_path: &Path,
    now_iso: &str,
    signer: &str,
    sign_key: &Path,
    reason: Option<&str>,
) -> io::Result<StampedAdrItem> {
    let rel_str = rel_path.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "ADR path is not valid UTF-8")
    })?;
    verify_safe_relative_md_path(rel_str)?;
    let raw = read_regular_file_nofollow(workspace_root, rel_path)?;
    let (vetoed_doc, uid, body_blake3, _sig) =
        veto_markdown_document(&raw, rel_str, now_iso, signer, sign_key, reason)?;
    write_regular_file_atomic_nofollow(workspace_root, rel_path, &vetoed_doc)?;
    Ok(StampedAdrItem {
        relative_path: rel_str.to_string(),
        uid,
        body_blake3,
    })
}

/// Sign and attach a domain-separated `cortex-adr-veto-v1` veto to all staged `.md` ADR files
/// inside `workspace_root` (enforcing the partial-staging guard and re-staging on disk).
pub fn veto_staged_adr_files(
    workspace_root: &Path,
    now_iso: &str,
    signer: &str,
    sign_key: &Path,
    reason: Option<&str>,
) -> io::Result<AdrStampReport> {
    let staged_md = collect_staged_md_files(workspace_root, "cortex adr veto --staged")?;
    let mut items = Vec::with_capacity(staged_md.len());
    for rel_str in &staged_md {
        let rel_path = verify_safe_relative_md_path(rel_str)?;
        let item = veto_adr_file_nofollow(workspace_root, rel_path, now_iso, signer, sign_key, reason)?;
        git_add_relative_path(workspace_root, rel_str)?;
        items.push(item);
    }
    Ok(AdrStampReport { stamped: items })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_staged_rejects_partial_staging_and_stamps_clean_staged_adr() {
        let tmp = std::env::temp_dir().join(format!("cx-adr-stamp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("_cortex/decisions")).expect("mkdir");

        for g in [
            &["init", "-q"][..],
            &["config", "user.email", "test@cortex.local"][..],
            &["config", "user.name", "Cortex Test"][..],
        ] {
            let _ = Command::new("git").current_dir(&tmp).args(g).status();
        }

        let adr_file = tmp.join("_cortex/decisions/001-sqlite-wal.md");
        fs::write(&adr_file, "# Use WAL mode\n\nAll pools enforce WAL.\n").expect("write v1");
        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["add", "_cortex/decisions/001-sqlite-wal.md"])
            .status()
            .expect("git add");

        // Append unstaged working-tree edit to simulate partial staging (`git add -p`).
        fs::write(
            &adr_file,
            "# Use WAL mode\n\nAll pools enforce WAL.\nUnstaged draft line.\n",
        )
        .expect("write unstaged hunk");

        let err = stamp_staged_adr_files(&tmp, "2026-11-15T12:00:00Z")
            .expect_err("must reject partially-staged .md file");
        assert!(err.to_string().contains("PARTIAL_STAGING_DETECTED"));

        // Stage the remaining edit cleanly and verify stamping succeeds.
        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["add", "_cortex/decisions/001-sqlite-wal.md"])
            .status()
            .expect("git add full");
        let report =
            stamp_staged_adr_files(&tmp, "2026-11-15T12:00:00Z").expect("clean stamp must pass");
        assert_eq!(report.stamped.len(), 1);
        assert_eq!(report.stamped[0].uid, "ADR-001-SQLITE-WAL");

        let stamped_text = fs::read_to_string(&adr_file).expect("read stamped");
        assert!(stamped_text.contains("epistemic_status: HUMAN_VERIFIED"));
        assert!(stamped_text.contains(&report.stamped[0].body_blake3));
        assert!(stamped_text.ends_with('\n') && !stamped_text.ends_with("\n\n"));

        // Verify `#39` + `NV-2`: canonical `body.trim()` digest and uppercase `.MD` extension support.
        let expected_hash = blake3::hash(
            "# Use WAL mode\n\nAll pools enforce WAL.\nUnstaged draft line.".as_bytes(),
        )
        .to_hex()
        .to_string();
        assert_eq!(report.stamped[0].body_blake3, expected_hash);

        let upper_adr = tmp.join("_cortex/decisions/002-UPPER.MD");
        fs::write(&upper_adr, "# Uppercase ADR\n\nCanonical body.\n\n").expect("write .MD");
        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["add", "_cortex/decisions/002-UPPER.MD"])
            .status()
            .expect("git add .MD");
        let upper_rep =
            stamp_staged_adr_files(&tmp, "2026-11-15T12:05:00Z").expect("stamp uppercase .MD");
        assert!(upper_rep.stamped.iter().any(|i| i.relative_path.ends_with("002-UPPER.MD")));

        let _ = fs::remove_dir_all(&tmp);
    }

    fn gen_ed25519_keypair(dir: &Path, name: &str) -> (PathBuf, String) {
        let key_path = dir.join(format!("{name}_ed25519"));
        let _ = fs::remove_file(&key_path);
        let _ = fs::remove_file(key_path.with_extension("pub"));
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success(), "ssh-keygen failed");
        let pubkey = fs::read_to_string(key_path.with_extension("pub"))
            .expect("read pubkey")
            .trim()
            .to_string();
        (key_path, pubkey)
    }

    #[test]
    fn cosign_migrates_legacy_upserts_idempotently_clears_on_change_vetoes_and_supersedes() {
        let tmp = std::env::temp_dir().join(format!("cx-adr-cosign-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        let (alice_key, alice_pub) = gen_ed25519_keypair(&tmp, "alice_sec");
        let (bob_key, bob_pub) = gen_ed25519_keypair(&tmp, "bob_arch");
        let reg = cortex_core::MaintainersRegistry::from_toml_str(&format!(
            "\
quorum_two_way_door = 1
quorum_one_way_door = 2

[[maintainers]]
id = \"alice-sec\"
role = \"security\"
pubkey = \"{alice_pub}\"
scopes = [\"crates/auth/**\"]

[[maintainers]]
id = \"bob-arch\"
role = \"architect\"
pubkey = \"{bob_pub}\"

[[approval_policies]]
name = \"auth-boundary\"
path_globs = [\"crates/auth/**\"]
risk_tags = [\"security\"]
min_quorum = 2
required_roles = [\"security\"]
veto_roles = [\"security\", \"architect\"]
"
        ))
        .expect("parse registry");

        let initial_raw = "\
---
uid: ADR-0400
title: Enforce mTLS between auth workers
reversibility: one_way_door
sensitivity: shareable
path_globs:
  - \"crates/auth/**\"
risk_tags:
  - security
---

All internal auth RPC channels require mutual TLS.
";
        let (s1, uid, hash1) = stamp_markdown_document_with_sig(
            initial_raw,
            "docs/adr/ADR-0400.md",
            "2026-11-26T10:00:00Z",
            Some("alice-sec"),
            Some(&alice_key),
        )
        .expect("first sign by alice");
        assert_eq!(uid, "ADR-0400");
        assert!(s1.contains("cortex_sigs:\n  - signer: alice-sec\n"));

        // Co-sign by bob on unchanged content preserves alice and appends bob.
        let (s2, _, hash2) = stamp_markdown_document_with_sig(
            &s1,
            "docs/adr/ADR-0400.md",
            "2026-11-26T10:05:00Z",
            Some("bob-arch"),
            Some(&bob_key),
        )
        .expect("cosign by bob");
        assert_eq!(hash1, hash2);

        // Idempotent re-stamp by bob keeps exactly 2 entries.
        let (s2_idem, _, _) = stamp_markdown_document_with_sig(
            &s2,
            "docs/adr/ADR-0400.md",
            "2026-11-26T10:06:00Z",
            Some("bob-arch"),
            Some(&bob_key),
        )
        .expect("idempotent re-sign by bob");
        let parsed2 = cortex_core::parse_markdown_adr(&s2_idem).expect("yaml_lite parse cosigned");
        assert_eq!(parsed2.frontmatter.cortex_sigs.len(), 2);
        let bound2 = cortex_core::adr_frontmatter_signing_digest(&parsed2.frontmatter, &hash2);
        let target = cortex_core::DecisionScopeTarget {
            path_globs: &parsed2.frontmatter.path_globs,
            risk_tags: &parsed2.frontmatter.risk_tags,
            is_high_risk: true,
            is_constitutional: false,
        };
        let audit2 = cortex_core::verify_adr_signatures_against_policy(
            &reg,
            "ADR-0400",
            &bound2,
            parsed2.frontmatter.cortex_sig.as_deref(),
            parsed2.frontmatter.cortex_signer.as_deref(),
            &parsed2.frontmatter.cortex_sigs,
            &target,
            2,
            "2026-11-26T10:10:00Z",
        );
        assert!(audit2.verdict.is_approved(), "expected Approved, got {:?}", audit2.verdict);
        assert_eq!(audit2.verified_approvers.len(), 2);

        // Legacy scalar `cortex_sig` + `cortex_signer` migrates cleanly without breaking alice!
        let alice_legacy_sig = cortex_core::sign_adr_ssh_keygen(&alice_key, "ADR-0400", &bound2)
            .expect("legacy sign");
        let legacy_doc = format!(
            "---\nuid: ADR-0400\ntitle: Enforce mTLS between auth workers\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\nrisk_tags:\n  - security\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {hash2}\ncortex_signer: alice-sec\ncortex_sig: |-\n  {}\n---\n\nAll internal auth RPC channels require mutual TLS.\n",
            alice_legacy_sig.replace('\n', "\n  ")
        );
        let (migrated, _, _) = stamp_markdown_document_with_sig(
            &legacy_doc,
            "docs/adr/ADR-0400.md",
            "2026-11-26T10:07:00Z",
            Some("bob-arch"),
            Some(&bob_key),
        )
        .expect("migrate legacy + cosign");
        let parsed_mig = cortex_core::parse_markdown_adr(&migrated).expect("parse migrated");
        assert_eq!(parsed_mig.frontmatter.cortex_sigs.len(), 2);
        assert!(parsed_mig.frontmatter.cortex_sig.is_none());

        // Veto by bob preserves alice's approval and produces GovernanceVerdict::Vetoed!
        let (vetoed, _, _, _) = veto_markdown_document(
            &s2_idem,
            "docs/adr/ADR-0400.md",
            "2026-11-26T10:08:00Z",
            "bob-arch",
            &bob_key,
            Some("Missing key rotation policy"),
        )
        .expect("veto by bob");
        let parsed_veto = cortex_core::parse_markdown_adr(&vetoed).expect("parse vetoed");
        assert_eq!(parsed_veto.frontmatter.cortex_sigs.len(), 2);
        assert!(parsed_veto.frontmatter.cortex_sigs.iter().any(|e| {
            e.signer == "bob-arch"
                && e.decision == SignatureDecision::Veto
                && e.reason.as_deref() == Some("Missing key rotation policy")
        }));
        let audit_veto = cortex_core::verify_adr_signatures_against_policy(
            &reg,
            "ADR-0400",
            &bound2,
            parsed_veto.frontmatter.cortex_sig.as_deref(),
            parsed_veto.frontmatter.cortex_signer.as_deref(),
            &parsed_veto.frontmatter.cortex_sigs,
            &target,
            2,
            "2026-11-26T10:10:00Z",
        );
        assert!(audit_veto.verdict.is_vetoed(), "expected Vetoed, got {:?}", audit_veto.verdict);

        // Editing bound frontmatter (`risk_tags`) or body atomically clears ALL stale signatures!
        let edited_risk = s2_idem.replace("  - security\n", "  - security\n  - crypto\n");
        let (re_stamped, _, _) = stamp_markdown_document_with_sig(
            &edited_risk,
            "docs/adr/ADR-0400.md",
            "2026-11-26T10:09:00Z",
            Some("alice-sec"),
            Some(&alice_key),
        )
        .expect("re-stamp after risk_tags change");
        let parsed_re = cortex_core::parse_markdown_adr(&re_stamped).expect("parse re-stamped");
        assert_eq!(parsed_re.frontmatter.cortex_sigs.len(), 1);
        assert_eq!(parsed_re.frontmatter.cortex_sigs[0].signer, "alice-sec");

        // `update_adr_supersedes_frontmatter` clears stale signatures when adding a new entry
        // (because `supersedes` is cryptographically bound into `adr_frontmatter_bound_digest`),
        // is idempotent on repeat, and preserves signatures once re-signed!
        let (sup1, changed1) = update_adr_supersedes_frontmatter(&s2_idem, "ADR-0100")
            .expect("add supersedes");
        assert!(changed1);
        let parsed_sup_unsigned = cortex_core::parse_markdown_adr(&sup1).expect("parse superseded");
        assert_eq!(
            parsed_sup_unsigned.frontmatter.supersedes,
            vec!["ADR-0100".to_string()]
        );
        assert!(
            parsed_sup_unsigned.frontmatter.cortex_sigs.is_empty(),
            "adding supersedes must clear stale signatures until re-signed"
        );
        let (sup_resigned, _, _) = stamp_markdown_document_with_sig(
            &sup1,
            "docs/adr/ADR-0400.md",
            "2026-11-26T10:12:00Z",
            Some("alice-sec"),
            Some(&alice_key),
        )
        .expect("re-sign after supersedes");
        let (sup2, changed2) = update_adr_supersedes_frontmatter(&sup_resigned, "ADR-0100")
            .expect("idempotent supersedes");
        assert!(!changed2);
        let parsed_sup = cortex_core::parse_markdown_adr(&sup2).expect("parse idempotent");
        assert_eq!(parsed_sup.frontmatter.supersedes, vec!["ADR-0100".to_string()]);
        assert_eq!(parsed_sup.frontmatter.cortex_sigs.len(), 1);
        assert!(update_adr_supersedes_frontmatter(&sup2, "ADR-0400").is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
