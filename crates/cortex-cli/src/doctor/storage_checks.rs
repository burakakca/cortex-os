//! `DOC-05` SCIP cache / Node runtime / model `SHA-256` & SCIP indexer checks and
//! `DOC-06` `0600` `snapshot.key` (`32B`) + `0700` `~/.cortex/run` permission checks.

#![forbid(unsafe_code)]

use crate::doctor::env_checks::find_binary_in_sanitized_path;
use crate::doctor::scip_checks::run_doc05_scip_and_lockfile_advisories;
use crate::doctor::{DoctorCheckResult, DoctorOptions};
use crate::exit_codes::CanonicalExitCode;
use crate::model_install::load_model_lockfile_nofollow;
use crate::neural_embed::artifacts::{
    is_valid_pinned_sha256, target_ort_dylib_pin_key, MAX_LOCKFILE_BYTES, ORT_DYLIB_FILE,
};
use crate::scip_runner::detect_project_marker;
use cortex_core::fs_safe::verify_no_symlink_chain_full;
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::{
    verify_file_sha256_nofollow, SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

const MODEL_MANIFEST_FILENAME: &str = "sha256.manifest";
const MODEL_LOCKFILE_FILENAME: &str = "toolchains.lock.json";
const MAX_MODEL_MANIFEST_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ModelDirLockfile {
    #[serde(default)]
    models: BTreeMap<String, ModelDirLockEntry>,
}

#[derive(Debug, Deserialize)]
struct ModelDirLockEntry {
    #[serde(default)]
    artifacts: BTreeMap<String, ModelDirArtifactPin>,
}

#[derive(Debug, Deserialize)]
struct ModelDirArtifactPin {
    #[serde(default)]
    sha256: String,
}

fn tamper(msg: impl Into<String>) -> (CanonicalExitCode, String) {
    (CanonicalExitCode::PolicyTamperDetected, msg.into())
}

fn checksum(msg: impl Into<String>) -> (CanonicalExitCode, String) {
    (CanonicalExitCode::ChecksumMismatch, msg.into())
}

fn verify_private_dir_doc05(
    path: &Path,
    euid: u32,
    label: &str,
) -> Result<(), (CanonicalExitCode, String)> {
    verify_no_symlink_chain_full(path).map_err(tamper)?;
    let meta = fs::symlink_metadata(path).map_err(|e| {
        tamper(format!("POLICY_TAMPER_DETECTED: DOC-05 lstat {label} `{}` failed: {e}", path.display()))
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != euid || (mode & 0o077) != 0 {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: DOC-05 {label} `{}` must be a 0700 directory owned by UID {euid} (mode={mode:04o}, uid={})",
            path.display(),
            meta.uid()
        )));
    }
    Ok(())
}

fn verify_private_file_meta_doc05(
    path: &Path,
    meta: &fs::Metadata,
    euid: u32,
) -> Result<(), (CanonicalExitCode, String)> {
    let mode = meta.permissions().mode() & 0o777;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != euid || (mode & 0o077) != 0 {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: DOC-05 `{}` must be a 0600 regular file owned by UID {euid} (mode={mode:04o}, uid={})",
            path.display(),
            meta.uid()
        )));
    }
    Ok(())
}

fn read_private_model_meta_nofollow(
    path: &Path,
    euid: u32,
    max_bytes: u64,
    label: &str,
) -> Result<String, (CanonicalExitCode, String)> {
    verify_no_symlink_chain_full(path).map_err(tamper)?;
    let sym = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(checksum(format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 missing `{label}` (`{}`)",
                path.display()
            )));
        }
        Err(e) => {
            return Err(tamper(format!(
                "POLICY_TAMPER_DETECTED: DOC-05 lstat `{}` failed: {e}",
                path.display()
            )));
        }
        Ok(m) => m,
    };
    verify_private_file_meta_doc05(path, &sym, euid)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            let code = if e.raw_os_error() == Some(libc::ELOOP) || e.kind() == io::ErrorKind::PermissionDenied {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ChecksumMismatch
            };
            (code, format!("DOC-05 failed opening `{}` with O_NOFOLLOW: {e}", path.display()))
        })?;
    let meta = file
        .metadata()
        .map_err(|e| tamper(format!("DOC-05 fstat `{}` failed: {e}", path.display())))?;
    verify_private_file_meta_doc05(path, &meta, euid)?;
    if meta.len() > max_bytes {
        return Err(checksum(format!(
            "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 `{}` exceeds {max_bytes}-byte cap",
            path.display()
        )));
    }
    let mut raw = String::new();
    (&mut file)
        .take(max_bytes + 1)
        .read_to_string(&mut raw)
        .map_err(|e| {
            checksum(format!("CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 failed reading `{}`: {e}", path.display()))
        })?;
    if raw.len() as u64 > max_bytes {
        return Err(checksum(format!(
            "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 `{}` exceeded {max_bytes}-byte cap",
            path.display()
        )));
    }
    Ok(raw)
}

fn parse_model_sha256_manifest(
    raw: &str,
    manifest_path: &Path,
) -> Result<BTreeMap<String, String>, (CanonicalExitCode, String)> {
    let mut entries = BTreeMap::new();
    for line in raw.lines() {
        let Some((digest_raw, fname)) = line.split_once("  ") else {
            return Err(checksum(format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 malformed sha256.manifest line in `{}`",
                manifest_path.display()
            )));
        };
        if fname.is_empty()
            || fname == "."
            || fname == ".."
            || fname.contains('/')
            || fname.contains('\\')
            || fname.contains('\0')
            || fname.trim() != fname
        {
            return Err(tamper(format!(
                "POLICY_TAMPER_DETECTED: DOC-05 unsafe filename `{fname}` in `{}`",
                manifest_path.display()
            )));
        }
        if fname == MODEL_MANIFEST_FILENAME || fname == MODEL_LOCKFILE_FILENAME {
            return Err(checksum(format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 metadata file `{fname}` must not appear in `{}`",
                manifest_path.display()
            )));
        }
        if digest_raw.trim() != digest_raw || !is_valid_pinned_sha256(digest_raw) {
            return Err(checksum(format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 invalid or placeholder SHA-256 `{digest_raw}` for `{fname}` in `{}`",
                manifest_path.display()
            )));
        }
        if entries.insert(fname.to_string(), digest_raw.to_ascii_lowercase()).is_some() {
            return Err(checksum(format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 duplicate entry `{fname}` in `{}`",
                manifest_path.display()
            )));
        }
    }
    if entries.is_empty() {
        return Err(checksum(format!(
            "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 empty sha256.manifest `{}`",
            manifest_path.display()
        )));
    }
    Ok(entries)
}

fn lookup_model_lock_sha256<'a>(
    artifacts: &'a BTreeMap<String, ModelDirArtifactPin>,
    filename: &str,
) -> Option<&'a str> {
    if filename == ORT_DYLIB_FILE {
        if let Some(arch_key) = target_ort_dylib_pin_key() {
            return artifacts
                .get(arch_key)
                .or_else(|| artifacts.get(ORT_DYLIB_FILE))
                .map(|p| p.sha256.trim());
        }
        if let Some(flat) = artifacts.get(ORT_DYLIB_FILE) {
            return Some(flat.sha256.trim());
        }
        let mut qualified = artifacts
            .iter()
            .filter(|(k, _)| k.starts_with("libonnxruntime.so:"))
            .map(|(_, v)| v.sha256.trim());
        let first = qualified.next()?;
        return qualified.next().is_none().then_some(first);
    }
    artifacts.get(filename).map(|p| p.sha256.trim())
}

fn verify_single_installed_model_dir(
    model_dir: &Path,
    model_id: &str,
    euid: u32,
) -> Result<(), (CanonicalExitCode, String)> {
    verify_private_dir_doc05(model_dir, euid, "model directory")?;

    let mut disk_files: Vec<String> = Vec::new();
    let rd = fs::read_dir(model_dir).map_err(|e| {
        tamper(format!("POLICY_TAMPER_DETECTED: DOC-05 read_dir `{}` failed: {e}", model_dir.display()))
    })?;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| {
            tamper(format!("POLICY_TAMPER_DETECTED: DOC-05 read_dir entry in `{}` failed: {e}", model_dir.display()))
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            tamper(format!("POLICY_TAMPER_DETECTED: DOC-05 lstat `{}` failed: {e}", path.display()))
        })?;
        verify_private_file_meta_doc05(&path, &meta, euid)?;
        disk_files.push(entry.file_name().to_string_lossy().into_owned());
    }
    disk_files.sort();

    let manifest_path = model_dir.join(MODEL_MANIFEST_FILENAME);
    let manifest_raw = read_private_model_meta_nofollow(
        &manifest_path,
        euid,
        MAX_MODEL_MANIFEST_BYTES,
        MODEL_MANIFEST_FILENAME,
    )?;
    let manifest_entries = parse_model_sha256_manifest(&manifest_raw, &manifest_path)?;

    let lock_path = model_dir.join(MODEL_LOCKFILE_FILENAME);
    let lock_raw = read_private_model_meta_nofollow(
        &lock_path,
        euid,
        MAX_LOCKFILE_BYTES,
        MODEL_LOCKFILE_FILENAME,
    )?;
    let lock: ModelDirLockfile = serde_json::from_str(&lock_raw).map_err(|e| {
        checksum(format!("CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 invalid JSON in `{}`: {e}", lock_path.display()))
    })?;
    let model_entry = lock.models.get(model_id).ok_or_else(|| {
        checksum(format!(
            "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 `{}` missing `models.{model_id}` entry",
            lock_path.display()
        ))
    })?;
    if model_entry.artifacts.is_empty() {
        return Err(checksum(format!(
            "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 `{}` has empty `models.{model_id}.artifacts`",
            lock_path.display()
        )));
    }

    for fname in &disk_files {
        if fname != MODEL_MANIFEST_FILENAME
            && fname != MODEL_LOCKFILE_FILENAME
            && !manifest_entries.contains_key(fname)
        {
            return Err(tamper(format!(
                "POLICY_TAMPER_DETECTED: DOC-05 unlisted file `{fname}` inside model directory `{}`",
                model_dir.display()
            )));
        }
    }

    for (fname, manifest_sha) in &manifest_entries {
        let Some(lock_pin_raw) = lookup_model_lock_sha256(&model_entry.artifacts, fname) else {
            return Err(checksum(format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 missing pin for `{fname}` in `{}`",
                lock_path.display()
            )));
        };
        if !is_valid_pinned_sha256(lock_pin_raw) {
            return Err(checksum(format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 unpinned or placeholder SHA-256 `{lock_pin_raw}` for `{fname}` in `{}`",
                lock_path.display()
            )));
        }
        let lock_sha = lock_pin_raw.to_ascii_lowercase();
        if !constant_time_eq(manifest_sha.as_bytes(), lock_sha.as_bytes()) {
            return Err(checksum(format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 `{fname}` manifest digest `{manifest_sha}` differs from lockfile pin `{lock_sha}` in `{}`",
                model_dir.display()
            )));
        }
        let artifact_path = model_dir.join(fname);
        if matches!(fs::symlink_metadata(&artifact_path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
            return Err(checksum(format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: DOC-05 missing model artifact `{fname}` in `{}`",
                model_dir.display()
            )));
        }
        verify_file_sha256_nofollow(&artifact_path, &lock_sha).map_err(|e| {
            let code = if e.contains("refusing symlink") || e.contains("POLICY_TAMPER_DETECTED") {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ChecksumMismatch
            };
            (code, format!("DOC-05 model `{model_id}` artifact `{fname}` failed verification: {e}"))
        })?;
    }
    Ok(())
}

/// Strictly read-only `DOC-05` verification of `$CORTEX_HOME/models/<model_id>/` (`StatelessZeroDb`).
pub(crate) fn verify_installed_models_dir(
    cortex_home: &Path,
    euid: u32,
) -> Result<usize, (CanonicalExitCode, String)> {
    let models_dir = cortex_home.join("models");
    verify_no_symlink_chain_full(&models_dir).map_err(tamper)?;
    match fs::symlink_metadata(&models_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) if crate::doctor::is_os_sandbox_eperm_io(&e) => {
            return Err((
                CanonicalExitCode::SandboxUnavailable,
                format!(
                    "SANDBOX_EPERM: DOC-05 cannot inspect `{}` under OS sandbox: {e}",
                    models_dir.display()
                ),
            ));
        }
        Err(e) => {
            return Err(tamper(format!(
                "POLICY_TAMPER_DETECTED: DOC-05 lstat `{}` failed: {e}",
                models_dir.display()
            )));
        }
        Ok(_) => {
            verify_private_dir_doc05(cortex_home, euid, "CORTEX_HOME")?;
            verify_private_dir_doc05(&models_dir, euid, "models root")?;
        }
    }

    let rd = fs::read_dir(&models_dir).map_err(|e| {
        tamper(format!("POLICY_TAMPER_DETECTED: DOC-05 read_dir `{}` failed: {e}", models_dir.display()))
    })?;
    let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry_res in rd {
        let entry = entry_res.map_err(|e| {
            tamper(format!("POLICY_TAMPER_DETECTED: DOC-05 read_dir `{}` failed: {e}", models_dir.display()))
        })?;
        entries.push((entry.file_name().to_string_lossy().into_owned(), entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut verified_models = 0usize;
    for (name, path) in entries {
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            tamper(format!("POLICY_TAMPER_DETECTED: DOC-05 lstat `{}` failed: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(tamper(format!(
                "POLICY_TAMPER_DETECTED: DOC-05 unexpected non-directory or symlink `{name}` under `{}`",
                models_dir.display()
            )));
        }
        if name.is_empty()
            || name.starts_with('.')
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || name.contains('\0')
        {
            return Err(tamper(format!(
                "POLICY_TAMPER_DETECTED: DOC-05 invalid or incomplete staging directory `{name}` under `{}`",
                models_dir.display()
            )));
        }
        verify_single_installed_model_dir(&path, &name, euid)?;
        verified_models += 1;
    }
    Ok(verified_models)
}

fn scan_readonly_dir_bytes(dir: &Path, depth: usize) -> u64 {
    if depth > 6 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() {
            sum = sum.saturating_add(meta.len());
        } else if meta.file_type().is_dir() {
            sum = sum.saturating_add(scan_readonly_dir_bytes(&p, depth + 1));
        }
    }
    sum
}

const MIN_SUPPORTED_NODE_MAJOR: u32 = 18;

fn parse_node_major_version(version_str: &str) -> Option<u32> {
    version_str
        .trim()
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
}

struct Doc05Accumulator {
    ok: bool,
    warn: bool,
    sandbox_restricted: bool,
    parts: Vec<String>,
    rem: Option<String>,
}

impl Doc05Accumulator {
    fn new() -> Self {
        Self {
            ok: true,
            warn: false,
            sandbox_restricted: false,
            parts: Vec::new(),
            rem: None,
        }
    }

    fn inspect_scip_cache_and_node(
        &mut self,
        opts: &DoctorOptions,
        euid: u32,
        record: &mut impl FnMut(CanonicalExitCode, String),
    ) {
        let scip_cache_dir = opts.cortex_home.join("scip-cache");
        match fs::symlink_metadata(&scip_cache_dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.parts.push(format!(
                    "scip_cache=0B(target={}GiB,high={}GiB)",
                    SCIP_CACHE_TARGET_BYTES / (1024 * 1024 * 1024),
                    SCIP_CACHE_HIGH_WATERMARK_BYTES / (1024 * 1024 * 1024)
                ));
            }
            Err(e) if crate::doctor::is_os_sandbox_eperm_io(&e) => {
                self.sandbox_restricted = true;
                let msg = format!(
                    "SANDBOX_EPERM: DOC-05 cannot inspect `{}` under OS sandbox: {e}",
                    scip_cache_dir.display()
                );
                self.parts.push(msg.clone());
                if self.rem.is_none() {
                    self.rem = Some(crate::doctor::SANDBOX_EPERM_REMEDIATION.to_string());
                }
                record(CanonicalExitCode::SandboxUnavailable, msg);
            }
            Err(e) => {
                self.ok = false;
                let msg = format!("DOC-05 failed lstat `{}`: {e}", scip_cache_dir.display());
                self.parts.push(msg.clone());
                record(CanonicalExitCode::PolicyTamperDetected, msg);
            }
            Ok(cmeta) => {
                let mode = cmeta.permissions().mode() & 0o777;
                if cmeta.file_type().is_symlink()
                    || !cmeta.file_type().is_dir()
                    || cmeta.uid() != euid
                    || (mode & 0o022) != 0
                {
                    self.ok = false;
                    let msg = format!(
                        "POLICY_TAMPER_DETECTED: DOC-05 `{}` has unsafe mode ({mode:04o})",
                        scip_cache_dir.display()
                    );
                    self.parts.push(msg.clone());
                    self.rem = Some(format!("chmod 0700 `{}`", scip_cache_dir.display()));
                    record(CanonicalExitCode::PolicyTamperDetected, msg);
                } else {
                    let bytes = scan_readonly_dir_bytes(&scip_cache_dir, 0);
                    self.parts.push(format!(
                        "scip_cache_bytes={bytes}(high_watermark={SCIP_CACHE_HIGH_WATERMARK_BYTES})"
                    ));
                }
            }
        }
        if let Ok(nout) = Command::new("node").arg("--version").output() {
            if nout.status.success() {
                let nv = String::from_utf8_lossy(&nout.stdout).trim().to_string();
                if let Some(maj) = parse_node_major_version(&nv) {
                    if maj < MIN_SUPPORTED_NODE_MAJOR {
                        self.ok = false;
                        let msg = format!(
                            "DOC-05 failed: node {nv} < v{MIN_SUPPORTED_NODE_MAJOR} LTS minimum"
                        );
                        self.parts.push(msg.clone());
                        self.rem = Some("Upgrade Node.js to >= 18 LTS".to_string());
                        record(CanonicalExitCode::ShallowRepoOrUsage, msg);
                    } else {
                        self.parts.push(format!("node={nv}"));
                    }
                }
            } else {
                self.parts.push("node=not_configured".to_string());
            }
        } else {
            self.parts.push("node=not_in_path".to_string());
        }
    }

    fn inspect_toolchain_and_models(
        &mut self,
        opts: &DoctorOptions,
        euid: u32,
        record: &mut impl FnMut(CanonicalExitCode, String),
    ) {
        let lockfile_path = opts.workspace.join("toolchains.lock.json");
        if fs::symlink_metadata(&lockfile_path).is_ok() {
            match load_model_lockfile_nofollow(&lockfile_path) {
                Ok(lock) => self.parts.push(format!("lockfile_models={}", lock.models.len())),
                Err(err) => {
                    self.ok = false;
                    let msg = format!("DOC-05 lockfile error: {err}");
                    self.parts.push(msg.clone());
                    let code = err.exit_code();
                    self.rem = Some(match code {
                        CanonicalExitCode::PolicyTamperDetected => {
                            "Restore regular non-symlink `toolchains.lock.json`".to_string()
                        }
                        _ => "Fix `toolchains.lock.json` JSON syntax".to_string(),
                    });
                    record(code, msg);
                }
            }
        }
        match detect_project_marker(&opts.workspace) {
            Some(marker) => {
                let bin = marker.indexer_binary();
                if find_binary_in_sanitized_path(bin, &opts.workspace).is_some() {
                    self.parts.push(format!("scip_indexer={bin}:present"));
                } else {
                    self.parts.push(format!(
                        "scip_indexer={bin}:absent (install: {})",
                        marker.ecosystem_install_hint()
                    ));
                }
            }
            None => self.parts.push("scip_indexer=none".to_string()),
        }
        match verify_installed_models_dir(&opts.cortex_home, euid) {
            Ok(0) => self.parts.push("models=absent (deterministic fallback)".to_string()),
            Ok(n) => self.parts.push(format!("verified_models={n}")),
            Err((CanonicalExitCode::SandboxUnavailable, msg)) => {
                self.sandbox_restricted = true;
                self.parts.push(msg.clone());
                if self.rem.is_none() {
                    self.rem = Some(crate::doctor::SANDBOX_EPERM_REMEDIATION.to_string());
                }
                record(CanonicalExitCode::SandboxUnavailable, msg);
            }
            Err((code, msg)) => {
                self.ok = false;
                self.parts.push(msg.clone());
                self.rem = Some(match code {
                    CanonicalExitCode::PolicyTamperDetected => {
                        "Fix permissions (0700 dirs / 0600 files), remove symlinks or unlisted files under `$CORTEX_HOME/models/`, or re-install via `cortex toolchain install <model_id>`".to_string()
                    }
                    _ => "Re-install pinned model artifacts via `cortex toolchain install <model_id>`".to_string(),
                });
                record(code, msg);
            }
        }
        match crate::neural_embed::resolve_embedder_selection_mode(None) {
            Ok(mode) => {
                let eff_model = crate::neural_embed::artifacts::detect_expected_local_model_id_for_mode(
                    &opts.cortex_home,
                    mode,
                );
                self.parts.push(format!("embedder_mode={}", mode.as_str()));
                self.parts.push(format!("effective_model_id={eff_model}"));
                if let Some(notice) = crate::neural_embed::passive_ugate_notice_for_model_id(eff_model)
                {
                    self.parts.push(notice.to_string());
                }
            }
            Err(msg) => {
                self.ok = false;
                self.parts.push(msg.clone());
                self.rem = Some(
                    "Set `CORTEX_EMBEDDER` to `auto`, `neural`, or `deterministic` (or unset it)."
                        .to_string(),
                );
                record(CanonicalExitCode::ShallowRepoOrUsage, msg);
            }
        }
    }
}

pub(crate) fn run_storage_and_toolchain_checks_doc05_doc06(
    opts: &DoctorOptions,
    euid: u32,
    checks: &mut Vec<DoctorCheckResult>,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) {
    let mut record = |code: CanonicalExitCode, msg: String| {
        if first_failure.is_none() {
            *first_failure = Some((code, msg));
        }
    };

    // --- DOC-05: SCIP cache, Node >= 18 LTS, & toolchain SHA-256 ---
    let mut doc05 = Doc05Accumulator::new();
    doc05.inspect_scip_cache_and_node(opts, euid, &mut record);
    doc05.inspect_toolchain_and_models(opts, euid, &mut record);
    let scip_adv = run_doc05_scip_and_lockfile_advisories(opts, euid);
    doc05.parts.extend(scip_adv.detail_parts);
    if let Some((code, msg)) = scip_adv.failure {
        doc05.ok = false;
        record(code, msg);
    }
    if scip_adv.sandbox_restricted {
        doc05.sandbox_restricted = true;
    }
    if scip_adv.warn {
        doc05.warn = true;
    }
    if doc05.rem.is_none() {
        doc05.rem = scip_adv.remediation;
    }
    checks.push(DoctorCheckResult {
        id: "DOC-05".to_string(),
        title: "SCIP 8-10 GiB Cache, Node Runtime & Toolchain SHA-256".to_string(),
        status: if !doc05.ok {
            "failed"
        } else if doc05.sandbox_restricted {
            "sandbox_restricted"
        } else if doc05.warn {
            "warn"
        } else {
            "ok"
        }
        .to_string(),
        detail: doc05.parts.join("; "),
        remediation: doc05.rem,
    });

    // --- DOC-06: `0600` `snapshot.key` (32B) & `0700` `~/.cortex/run` ---
    let mut doc06_ok = true;
    let mut doc06_sandbox_restricted = false;
    let mut doc06_parts = Vec::new();
    let mut doc06_rem = None;
    if let Ok(hmeta) = fs::symlink_metadata(&opts.cortex_home)
        && (hmeta.file_type().is_symlink() || !hmeta.file_type().is_dir() || hmeta.uid() != euid)
    {
        doc06_ok = false;
        let msg = format!(
            "POLICY_TAMPER_DETECTED: DOC-06 `{}` must be a real directory owned by UID {euid}",
            opts.cortex_home.display()
        );
        doc06_parts.push(msg.clone());
        doc06_rem = Some(format!(
            "Ensure `{}` is a private 0700 directory",
            opts.cortex_home.display()
        ));
        record(CanonicalExitCode::PolicyTamperDetected, msg);
    }
    let snap_key_path = opts.cortex_home.join("snapshot.key");
    match fs::symlink_metadata(&snap_key_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc06_parts.push("snapshot_key=absent_lazy_init".to_string());
        }
        Err(e) if crate::doctor::is_os_sandbox_eperm_io(&e) => {
            doc06_sandbox_restricted = true;
            let msg = format!(
                "SANDBOX_EPERM: DOC-06 cannot inspect `{}` under OS sandbox: {e}",
                snap_key_path.display()
            );
            doc06_parts.push(msg.clone());
            if doc06_rem.is_none() {
                doc06_rem = Some(crate::doctor::SANDBOX_EPERM_REMEDIATION.to_string());
            }
            record(CanonicalExitCode::SandboxUnavailable, msg);
        }
        Err(e) => {
            doc06_ok = false;
            let msg = format!("DOC-06 lstat `{}` failed: {e}", snap_key_path.display());
            doc06_parts.push(msg.clone());
            record(CanonicalExitCode::PolicyTamperDetected, msg);
        }
        Ok(kmeta) => {
            let mode = kmeta.permissions().mode() & 0o777;
            if kmeta.file_type().is_symlink()
                || !kmeta.file_type().is_file()
                || kmeta.uid() != euid
                || (mode & 0o077) != 0
                || kmeta.len() != 32
            {
                doc06_ok = false;
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: DOC-06 `{}` must be a 32-byte 0600 regular file owned by UID {euid} (mode={mode:04o}, len={})",
                    snap_key_path.display(),
                    kmeta.len()
                );
                doc06_parts.push(msg.clone());
                doc06_rem = Some(format!("chmod 0600 `{}`", snap_key_path.display()));
                record(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                doc06_parts.push(format!("snapshot_key=0600_32B_verified(mode={mode:04o})"));
            }
        }
    }
    let run_dir = opts.cortex_home.join("run");
    match fs::symlink_metadata(&run_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc06_parts.push("run_dir=absent_lazy_init".to_string());
        }
        Err(e) if crate::doctor::is_os_sandbox_eperm_io(&e) => {
            doc06_sandbox_restricted = true;
            let msg = format!(
                "SANDBOX_EPERM: DOC-06 cannot inspect `{}` under OS sandbox: {e}",
                run_dir.display()
            );
            doc06_parts.push(msg.clone());
            if doc06_rem.is_none() {
                doc06_rem = Some(crate::doctor::SANDBOX_EPERM_REMEDIATION.to_string());
            }
            record(CanonicalExitCode::SandboxUnavailable, msg);
        }
        Err(e) => {
            doc06_ok = false;
            let msg = format!("DOC-06 lstat `{}` failed: {e}", run_dir.display());
            doc06_parts.push(msg.clone());
            record(CanonicalExitCode::PolicyTamperDetected, msg);
        }
        Ok(rmeta) => {
            let mode = rmeta.permissions().mode() & 0o777;
            if rmeta.file_type().is_symlink()
                || !rmeta.file_type().is_dir()
                || rmeta.uid() != euid
                || (mode & 0o077) != 0
            {
                doc06_ok = false;
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: DOC-06 `{}` must be a 0700 directory owned by UID {euid} (mode={mode:04o})",
                    run_dir.display()
                );
                doc06_parts.push(msg.clone());
                doc06_rem = Some(format!("chmod 0700 `{}`", run_dir.display()));
                record(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                doc06_parts.push(format!("run_dir=0700_verified(mode={mode:04o})"));
            }
        }
    }
    checks.push(DoctorCheckResult {
        id: "DOC-06".to_string(),
        title: "0600 snapshot.key (32B) & 0700 ~/.cortex/run Directory".to_string(),
        status: if !doc06_ok {
            "failed"
        } else if doc06_sandbox_restricted {
            "sandbox_restricted"
        } else {
            "ok"
        }
        .to_string(),
        detail: doc06_parts.join("; "),
        remediation: doc06_rem,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m15_doc05_enforces_nodejs_18_lts_minimum() {
        assert_eq!(MIN_SUPPORTED_NODE_MAJOR, 18);
        for old in ["v14.21.3", "v16.20.2", "v17.9.1"] {
            let maj = parse_node_major_version(old).expect("parse old node version");
            assert!(
                maj < MIN_SUPPORTED_NODE_MAJOR,
                "Node {old} must fail DOC-05 (< 18 LTS)"
            );
        }
        for supported in ["v18.0.0", "v20.11.1", "v22.12.0", "v26.13.1"] {
            let maj = parse_node_major_version(supported).expect("parse supported node version");
            assert!(
                maj >= MIN_SUPPORTED_NODE_MAJOR,
                "Node {supported} must pass DOC-05 (>= 18 LTS)"
            );
        }
        assert_eq!(parse_node_major_version("invalid"), None);
    }
}
