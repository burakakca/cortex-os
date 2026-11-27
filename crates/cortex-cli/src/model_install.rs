//! Pinned neural model installer (`cortex toolchain install <model_id>`, `ADR-0007`).
//!
//! Embedded `toolchains.lock.json` trust root, generic `<model_id>`, 3-way target triples
//! `(os, env, arch)`, `--from-dir`/`file://`/TLS-1.3 `https://`, safe single-member ORT `.tgz` &
//! raw `.so` handling, atomic `0700`/`0600` staging, and per-model lockfile isolation (NEVER
//! creates or overwrites global `$CORTEX_HOME/toolchains.lock.json`).

#![forbid(unsafe_code)]

use crate::commands::common::resolve_cortex_home_dir;
use crate::ipc::{constant_time_eq, current_euid};
use crate::toolchain::{
    ScopedStageDir, ToolchainInstallError, atomic_swap_staged_dir, copy_local_regular_file,
    fetch_artifact_to_temp, is_valid_pinned_sha256, sha256_file,
};
use cortex_core::fs_safe::{
    create_dir_0700_nofollow, read_to_string_nofollow, verify_no_symlink_chain_full,
    write_atomic_nofollow_0600,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Compile-time embedded default lockfile trust root (`ADR-0007` §2).
pub const EMBEDDED_TOOLCHAINS_LOCK_JSON: &str = include_str!("../../../toolchains.lock.json");
pub const MODEL_LOCKFILE_SCHEMA_VERSION: &str = "3.8.0";
pub const MAX_MODEL_WEIGHTS_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_MODEL_TOKENIZER_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MODEL_ORT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MODEL_LOCKFILE_BYTES: usize = 1024 * 1024;
const MANIFEST_FILENAME: &str = "sha256.manifest";
const LOCKFILE_FILENAME: &str = "toolchains.lock.json";

fn default_schema_v() -> String { MODEL_LOCKFILE_SCHEMA_VERSION.to_string() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelLockfile {
    #[serde(default = "default_schema_v")]
    pub schema_version: String,
    #[serde(default)]
    pub models: BTreeMap<String, ModelLockEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelLockEntry {
    pub version: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, ModelArtifactEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelArtifactEntry {
    pub url: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extract_member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum ModelLockSource { Embedded, File(PathBuf) }

#[derive(Debug, Clone)]
pub struct ModelInstallOptions {
    pub model_id: String,
    pub lock_source: ModelLockSource,
    pub platform_override: Option<String>,
    pub from_dir: Option<PathBuf>,
    pub cortex_home_override: Option<PathBuf>,
    pub dest_root_override: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelInstallReceipt {
    pub model_id: String,
    pub version: String,
    pub target: String,
    pub installed_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub lockfile_path: PathBuf,
    pub artifacts: BTreeMap<String, String>,
}

type TargetArtifactSpec = (&'static str, &'static [&'static str], u64);

/// Canonical 3-way target triple `(target_os, target_env, target_arch)` for model installs.
pub const fn current_model_target_triple() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    { return "darwin-arm64"; }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    { return "darwin-x86_64"; }
    #[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
    { return "linux-gnu-x86_64"; }
    #[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "aarch64"))]
    { return "linux-gnu-arm64"; }
    #[cfg(all(target_os = "linux", target_env = "musl", target_arch = "x86_64"))]
    { return "linux-musl-x86_64"; }
    #[cfg(all(target_os = "linux", target_env = "musl", target_arch = "aarch64"))]
    { return "linux-musl-arm64"; }
    #[allow(unreachable_code)]
    "unsupported-target"
}

fn required_artifacts_for_target(target: &str) -> Result<&'static [TargetArtifactSpec], ToolchainInstallError> {
    const DARWIN: &[TargetArtifactSpec] = &[
        ("model.safetensors", &["model.safetensors"], MAX_MODEL_WEIGHTS_BYTES),
        ("sentencepiece.bpe.model", &["sentencepiece.bpe.model"], MAX_MODEL_TOKENIZER_BYTES),
    ];
    const GNU_X64: &[TargetArtifactSpec] = &[
        ("model_qint8.onnx", &["model_qint8.onnx"], MAX_MODEL_WEIGHTS_BYTES),
        ("sentencepiece.bpe.model", &["sentencepiece.bpe.model"], MAX_MODEL_TOKENIZER_BYTES),
        ("libonnxruntime.so", &["libonnxruntime.so:linux-gnu-x86_64", "libonnxruntime.so"], MAX_MODEL_ORT_BYTES),
    ];
    const GNU_ARM: &[TargetArtifactSpec] = &[
        ("model_qint8.onnx", &["model_qint8.onnx"], MAX_MODEL_WEIGHTS_BYTES),
        ("sentencepiece.bpe.model", &["sentencepiece.bpe.model"], MAX_MODEL_TOKENIZER_BYTES),
        ("libonnxruntime.so", &["libonnxruntime.so:linux-gnu-arm64", "libonnxruntime.so"], MAX_MODEL_ORT_BYTES),
    ];
    const MUSL: &[TargetArtifactSpec] = &[
        ("model_unfused_qint8.onnx", &["model_unfused_qint8.onnx"], MAX_MODEL_WEIGHTS_BYTES),
        ("sentencepiece.bpe.model", &["sentencepiece.bpe.model"], MAX_MODEL_TOKENIZER_BYTES),
    ];
    match target {
        "darwin-arm64" | "darwin-x86_64" => Ok(DARWIN),
        "linux-gnu-x86_64" => Ok(GNU_X64),
        "linux-gnu-arm64" => Ok(GNU_ARM),
        "linux-musl-x86_64" | "linux-musl-arm64" => Ok(MUSL),
        _ => Err(ToolchainInstallError::InvalidUsage(format!("unsupported model target triple `{target}`"))),
    }
}

/// Strictly reject unsafe `<model_id>` values containing `/`, `\`, `..`, NUL, or leading `.` (`EXIT 78`).
pub fn validate_safe_model_id(model_id: &str) -> Result<(), ToolchainInstallError> {
    let ok = !model_id.is_empty()
        && model_id == model_id.trim()
        && model_id.len() <= 128
        && !model_id.starts_with(['.', '-'])
        && !model_id.contains("..")
        && !model_id.contains(['/', '\\', '\0'])
        && model_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !ok {
        return Err(ToolchainInstallError::PolicyTamper(format!("unsafe model identifier `{model_id}` rejected")));
    }
    Ok(())
}

pub fn parse_model_lockfile_str(raw: &str, label: &str) -> Result<ModelLockfile, ToolchainInstallError> {
    serde_json::from_str::<ModelLockfile>(raw)
        .map_err(|e| ToolchainInstallError::InvalidUsage(format!("invalid model lockfile JSON in {label}: {e}")))
}

/// Read and parse a `ModelLockfile` strictly via `O_NOFOLLOW | O_NONBLOCK` (`<= 1 MiB`).
pub fn load_model_lockfile_nofollow(path: &Path) -> Result<ModelLockfile, ToolchainInstallError> {
    verify_no_symlink_chain_full(path).map_err(ToolchainInstallError::PolicyTamper)?;
    let raw = read_to_string_nofollow(path, MAX_MODEL_LOCKFILE_BYTES).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) || e.kind() == io::ErrorKind::PermissionDenied {
            ToolchainInstallError::PolicyTamper(format!("refusing unsafe lockfile `{}`: {e}", path.display()))
        } else {
            ToolchainInstallError::InvalidUsage(format!("cannot read lockfile `{}`: {e}", path.display()))
        }
    })?;
    parse_model_lockfile_str(&raw, &path.display().to_string())
}

fn validate_pinned_sha256(raw: &str, model_id: &str, target: &str) -> Result<String, ToolchainInstallError> {
    let trimmed = raw.trim();
    if trimmed.to_ascii_uppercase().contains("REPLACE_WITH_SHA256") || !is_valid_pinned_sha256(trimmed) {
        return Err(ToolchainInstallError::ChecksumMismatch {
            tool: model_id.to_string(),
            platform: target.to_string(),
            expected: trimmed.to_string(),
            actual: "UNPINNED_OR_PLACEHOLDER_MANIFEST_DIGEST".to_string(),
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_safe_extract_member(member: &str) -> Result<&str, ToolchainInstallError> {
    let ok = !member.is_empty()
        && member.len() <= 512
        && !member.starts_with(['/', '-'])
        && !member.contains(['\\', '\0'])
        && !member.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        && !member.split('/').any(|seg| seg.is_empty() || seg == "..");
    if !ok {
        return Err(ToolchainInstallError::PolicyTamper(format!("unsafe archive extract_member `{member}` rejected")));
    }
    Ok(member)
}

fn ensure_private_owned_dir_0700(dir: &Path) -> Result<(), ToolchainInstallError> {
    verify_no_symlink_chain_full(dir).map_err(ToolchainInstallError::PolicyTamper)?;
    create_dir_0700_nofollow(dir).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied || e.to_string().contains("POLICY_TAMPER_DETECTED") {
            ToolchainInstallError::PolicyTamper(e.to_string())
        } else {
            ToolchainInstallError::Io(format!("prepare `{}` failed: {e}", dir.display()))
        }
    })?;
    let meta = fs::symlink_metadata(dir).map_err(|e| ToolchainInstallError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != current_euid() {
        return Err(ToolchainInstallError::PolicyTamper(format!("unsafe or foreign-owned dir `{}`", dir.display())));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| ToolchainInstallError::Io(format!("chmod 0700 `{}`: {e}", dir.display())))
}

fn verify_file_digest_ct(path: &Path, expected_lower: &str, model_id: &str, target: &str) -> Result<(), ToolchainInstallError> {
    let actual = sha256_file(path).map_err(|e| ToolchainInstallError::Io(format!("hash `{}`: {e}", path.display())))?;
    if !constant_time_eq(expected_lower.as_bytes(), actual.as_bytes()) {
        return Err(ToolchainInstallError::ChecksumMismatch {
            tool: model_id.to_string(),
            platform: target.to_string(),
            expected: expected_lower.to_string(),
            actual,
        });
    }
    Ok(())
}

fn extract_single_regular_tgz_member(
    archive_path: &Path,
    member: &str,
    dest_path: &Path,
    max_bytes: u64,
) -> Result<(), ToolchainInstallError> {
    type E = ToolchainInstallError;
    validate_safe_extract_member(member)?;
    let list = Command::new("tar").args(["-tvzf"]).arg(archive_path).output()
        .map_err(|e| E::Io(format!("tar -tvzf failed: {e}")))?;
    if !list.status.success() {
        return Err(E::PolicyTamper(format!("tar -tvzf failed for `{}`", archive_path.display())));
    }
    let text = String::from_utf8(list.stdout).map_err(|_| E::PolicyTamper("non-UTF-8 tar -tvzf output".into()))?;
    let mut regular_matches = 0usize;
    for line in text.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty()) {
        let is_link = line.contains(" -> ") || line.contains(" link to ");
        let lhs = line.split_once(" -> ").or_else(|| line.split_once(" link to ")).map_or(line, |(l, _)| l);
        if lhs.split_whitespace().last() == Some(member) {
            if is_link || !line.starts_with('-') {
                return Err(E::PolicyTamper(format!("archive member `{member}` is not regular: `{line}`")));
            }
            regular_matches += 1;
        }
    }
    if regular_matches != 1 {
        return Err(E::PolicyTamper(format!("expected unique regular member `{member}` (found {regular_matches})")));
    }

    let mut child = Command::new("tar").args(["-xOzf"]).arg(archive_path).arg(member)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
        .map_err(|e| E::Io(format!("spawn tar -xOzf: {e}")))?;
    let stdout = child.stdout.take().ok_or_else(|| E::Io("tar stdout missing".into()))?;
    let mut out = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW)
        .open(dest_path).map_err(|e| E::Io(format!("open `{}`: {e}", dest_path.display())))?;
    let copied = io::copy(&mut stdout.take(max_bytes.saturating_add(1)), &mut out).map_err(|e| {
        let _ = child.kill(); let _ = child.wait();
        E::Io(format!("extract `{member}`: {e}"))
    })?;
    if copied > max_bytes {
        let _ = child.kill(); let _ = child.wait();
        return Err(E::InvalidUsage(format!("extracted `{member}` exceeded {max_bytes}-byte cap")));
    }
    out.sync_all().map_err(|e| E::Io(e.to_string()))?;
    fs::set_permissions(dest_path, fs::Permissions::from_mode(0o600)).map_err(|e| E::Io(e.to_string()))?;
    let status = child.wait().map_err(|e| E::Io(e.to_string()))?;
    if !status.success() {
        return Err(E::Io(format!("tar -xOzf failed for `{member}` ({status})")));
    }
    Ok(())
}

fn url_archive_basename(url: &str) -> Option<&str> {
    let base = url.split(['?', '#']).next()?.rsplit('/').next()?;
    (!base.is_empty() && base != "." && base != ".." && !base.contains(['\\', '\0'])).then_some(base)
}

/// Verify and atomically install all target-required artifacts for `<model_id>` into
/// `$CORTEX_HOME/models/<model_id>/`. NEVER creates or overwrites global `$CORTEX_HOME/toolchains.lock.json`.
pub fn install_model_artifacts(opts: &ModelInstallOptions) -> Result<ModelInstallReceipt, ToolchainInstallError> {
    type E = ToolchainInstallError;
    validate_safe_model_id(&opts.model_id)?;
    let (lock, lock_label) = match &opts.lock_source {
        ModelLockSource::Embedded => (
            parse_model_lockfile_str(EMBEDDED_TOOLCHAINS_LOCK_JSON, "embedded toolchains.lock.json")?,
            "embedded toolchains.lock.json".to_string(),
        ),
        ModelLockSource::File(p) => (load_model_lockfile_nofollow(p)?, p.display().to_string()),
    };
    let entry = lock.models.get(&opts.model_id)
        .ok_or_else(|| E::InvalidUsage(format!("model '{}' not found in {lock_label}", opts.model_id)))?;
    let version = entry.version.trim();
    if version.is_empty() || version.len() > 64 {
        return Err(E::InvalidUsage(format!("invalid model version `{version}`")));
    }
    let target = opts.platform_override.as_deref().unwrap_or(current_model_target_triple()).to_string();
    let specs = required_artifacts_for_target(&target)?;
    if let Some(ref dir) = opts.from_dir {
        verify_no_symlink_chain_full(dir).map_err(E::PolicyTamper)?;
        let m = fs::symlink_metadata(dir)
            .map_err(|e| E::InvalidUsage(format!("stat --from-dir `{}`: {e}", dir.display())))?;
        if m.file_type().is_symlink() {
            return Err(E::PolicyTamper(format!("symlinked --from-dir `{}`", dir.display())));
        }
        if !m.file_type().is_dir() {
            return Err(E::InvalidUsage(format!("--from-dir `{}` is not a directory", dir.display())));
        }
    }

    let mut resolved = Vec::with_capacity(specs.len());
    for &(dest_filename, lock_keys, hard_cap) in specs {
        let (lock_key, pin) = lock_keys.iter().find_map(|&k| entry.artifacts.get(k).map(|v| (k, v)))
            .ok_or_else(|| E::InvalidUsage(format!("missing lockfile artifact `{}` for `{}` ({target}) in {lock_label}", lock_keys[0], opts.model_id)))?;
        let expected_sha = validate_pinned_sha256(&pin.sha256, &opts.model_id, &target)?;
        let archive_pin = match (pin.archive_sha256.as_deref(), pin.extract_member.as_deref()) {
            (Some(arch_sha), Some(member)) => {
                let arch_low = validate_pinned_sha256(arch_sha, &opts.model_id, &target)?;
                validate_safe_extract_member(member)?;
                Some((arch_low, member))
            }
            (None, None) => None,
            _ => return Err(E::ChecksumMismatch {
                tool: opts.model_id.clone(),
                platform: target.clone(),
                expected: "BOTH_ARCHIVE_SHA256_AND_EXTRACT_MEMBER".into(),
                actual: format!("INCOMPLETE_ARCHIVE_PIN({lock_key})"),
            }),
        };
        let cap = match pin.max_bytes {
            Some(0) => return Err(E::InvalidUsage(format!("artifact `{lock_key}` has max_bytes=0"))),
            Some(n) => n.min(hard_cap),
            None => hard_cap,
        };
        resolved.push((dest_filename, lock_key, pin, expected_sha, archive_pin, cap));
    }

    let models_root = if let Some(ref dest) = opts.dest_root_override {
        ensure_private_owned_dir_0700(dest)?;
        dest.clone()
    } else {
        let ch = opts.cortex_home_override.clone().unwrap_or_else(resolve_cortex_home_dir);
        ensure_private_owned_dir_0700(&ch)?;
        let mr = ch.join("models");
        ensure_private_owned_dir_0700(&mr)?;
        mr
    };
    let final_dir = models_root.join(&opts.model_id);
    if let Ok(m) = fs::symlink_metadata(&final_dir)
        && (m.file_type().is_symlink() || !m.file_type().is_dir() || m.uid() != current_euid())
    {
        return Err(E::PolicyTamper(format!("unsafe model destination `{}`", final_dir.display())));
    }

    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let dl_guard = ScopedStageDir::create_fresh_0700(models_root.join(format!(".dl-{}-{}", opts.model_id, &nonce[..16])))?;
    let mut stage_guard = ScopedStageDir::create_fresh_0700(models_root.join(format!(".stage-{}-{}", opts.model_id, &nonce[..16])))?;

    let (mut verified_files, mut scoped_artifacts) = (BTreeMap::new(), BTreeMap::new());
    for (idx, (dest_name, lock_key, pin, expected_sha, archive_pin, cap)) in resolved.into_iter().enumerate() {
        let stage_dest = stage_guard.path().join(dest_name);
        let use_tgz = if let Some(ref from_dir) = opts.from_dir {
            let plain_src = from_dir.join(dest_name);
            match fs::symlink_metadata(&plain_src) {
                Ok(_) => { copy_local_regular_file(&plain_src, &stage_dest, cap)?; None }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let (arch_sha, member) = archive_pin.clone().ok_or_else(|| {
                        E::InvalidUsage(format!("missing `{dest_name}` in --from-dir `{}`", from_dir.display()))
                    })?;
                    let base = url_archive_basename(&pin.url)
                        .ok_or_else(|| E::InvalidUsage(format!("missing `{dest_name}` in --from-dir")))?;
                    Some((Some(from_dir.join(OsStr::new(base))), arch_sha, member))
                }
                Err(e) => return Err(E::Io(format!("lstat `{}`: {e}", plain_src.display()))),
            }
        } else if let Some((arch_sha, member)) = archive_pin.clone() {
            Some((None, arch_sha, member))
        } else {
            fetch_artifact_to_temp(&pin.url, None, &stage_dest, cap)?;
            None
        };
        if let Some((local_tgz, arch_sha, member)) = use_tgz {
            let tmp_arch = dl_guard.path().join(format!("arch-{idx}.tgz"));
            fetch_artifact_to_temp(&pin.url, local_tgz.as_deref(), &tmp_arch, cap)?;
            verify_file_digest_ct(&tmp_arch, &arch_sha, &opts.model_id, &target)?;
            extract_single_regular_tgz_member(&tmp_arch, member, &stage_dest, cap)?;
        }
        verify_file_digest_ct(&stage_dest, &expected_sha, &opts.model_id, &target)?;
        fs::set_permissions(&stage_dest, fs::Permissions::from_mode(0o600)).map_err(|e| E::Io(e.to_string()))?;
        verified_files.insert(dest_name.to_string(), expected_sha.clone());
        let mut norm_pin = pin.clone();
        norm_pin.sha256 = expected_sha;
        if let Some((arch_sha, _)) = archive_pin { norm_pin.archive_sha256 = Some(arch_sha); }
        scoped_artifacts.insert(lock_key.to_string(), norm_pin);
    }
    drop(dl_guard);

    let manifest_text: String = verified_files.iter().map(|(f, s)| format!("{s}  {f}\n")).collect();
    write_atomic_nofollow_0600(&stage_guard.path().join(MANIFEST_FILENAME), manifest_text.as_bytes())
        .map_err(|e| E::Io(format!("write {MANIFEST_FILENAME}: {e}")))?;
    let scoped_lock = ModelLockfile {
        schema_version: MODEL_LOCKFILE_SCHEMA_VERSION.to_string(),
        models: BTreeMap::from([(opts.model_id.clone(), ModelLockEntry { version: version.to_string(), artifacts: scoped_artifacts })]),
    };
    let mut lock_bytes = serde_json::to_vec_pretty(&scoped_lock).map_err(|e| E::Io(e.to_string()))?;
    lock_bytes.push(b'\n');
    write_atomic_nofollow_0600(&stage_guard.path().join(LOCKFILE_FILENAME), &lock_bytes)
        .map_err(|e| E::Io(format!("write {LOCKFILE_FILENAME}: {e}")))?;

    let backup = models_root.join(format!(".old-{}-{}", opts.model_id, &nonce[..16]));
    atomic_swap_staged_dir(&mut stage_guard, &final_dir, &backup)?;

    Ok(ModelInstallReceipt {
        model_id: opts.model_id.clone(),
        version: version.to_string(),
        target,
        manifest_path: final_dir.join(MANIFEST_FILENAME),
        lockfile_path: final_dir.join(LOCKFILE_FILENAME),
        installed_dir: final_dir,
        artifacts: verified_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_lockfile_parses_and_model_id_validation_fails_closed() {
        let parsed = parse_model_lockfile_str(EMBEDDED_TOOLCHAINS_LOCK_JSON, "embedded").expect("parse");
        assert!(!parsed.schema_version.is_empty());
        for valid in ["multilingual-e5-small", "nli_cross.v1", "model01"] {
            assert!(validate_safe_model_id(valid).is_ok(), "{valid}");
        }
        for bad in ["", "../escape", ".hidden", "a/b", "a\\b", "foo\0bar", "-flag", " a "] {
            assert_eq!(validate_safe_model_id(bad).expect_err(bad).exit_code().code(), 78, "{bad}");
        }
    }

    #[test]
    fn target_triple_specs_match_adr0007_matrix() {
        assert_eq!(
            required_artifacts_for_target("darwin-arm64").unwrap().iter().map(|s| s.0).collect::<Vec<_>>(),
            vec!["model.safetensors", "sentencepiece.bpe.model"]
        );
        let gnu_x64 = required_artifacts_for_target("linux-gnu-x86_64").unwrap();
        assert_eq!(gnu_x64.iter().map(|s| s.0).collect::<Vec<_>>(), vec!["model_qint8.onnx", "sentencepiece.bpe.model", "libonnxruntime.so"]);
        assert_eq!(gnu_x64[2].1, &["libonnxruntime.so:linux-gnu-x86_64", "libonnxruntime.so"]);
        assert_eq!(required_artifacts_for_target("linux-gnu-arm64").unwrap()[2].1, &["libonnxruntime.so:linux-gnu-arm64", "libonnxruntime.so"]);
        assert_eq!(
            required_artifacts_for_target("linux-musl-x86_64").unwrap().iter().map(|s| s.0).collect::<Vec<_>>(),
            vec!["model_unfused_qint8.onnx", "sentencepiece.bpe.model"]
        );
        assert!(required_artifacts_for_target("windows-x86_64").is_err());
    }
}
