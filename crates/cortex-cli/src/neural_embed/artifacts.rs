//! Fail-closed `O_NOFOLLOW` neural model artifact discovery & `toolchains.lock.json`
//! `SHA-256` verification (`ADR-0006` §1.2, `H14`).
//!
//! Security invariants:
//! - Every weight file (`.safetensors`, `.onnx`), `sentencepiece.bpe.model`, `word_embeddings.bin`,
//!   and Linux GNU `libonnxruntime.so` is verified against a pinned 64-hex `SHA-256` digest from
//!   `toolchains.lock.json` (opened `O_NOFOLLOW | O_NONBLOCK`, bounded `<= 1 MiB`).
//! - Weight bytes and tokenizer bytes are verified in a single streaming `O_NOFOLLOW` read
//!   (`cortex_core::read_file_verified_sha256_nofollow`), eliminating TOCTOU between hashing
//!   and loading and respecting the `P3` zero-`mmap` crash-safety invariant.
//! - Tampered digests, placeholder digests (`REPLACE_WITH_SHA256_*`), symlinks, or partial
//!   installations **always fail closed** (`Err(...)`) — even in `Auto` mode. Clean absence of
//!   model files returns `Ok(ArtifactDiscovery::Absent(_))` so `Auto` mode can cleanly fall back.

#![forbid(unsafe_code)]

use super::EmbedderResolveOptions;
use cortex_core::fs_safe::verify_no_symlink_chain_full;
#[cfg(feature = "embed-runtime")]
use cortex_core::{
    read_file_verified_sha256_nofollow, verify_file_sha256_nofollow, MAX_SENTENCEPIECE_MODEL_BYTES,
};
use cortex_core::{
    Embedder, PreadTableEmbedder, SpFairseqTokenizer, CORTEX_EMBED_WEIGHTS_ENV,
};
use cortex_sys::uid::current_euid;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Environment override pointing to a local `multilingual-e5-small` model directory.
pub const CORTEX_NEURAL_MODEL_DIR_ENV: &str = "CORTEX_NEURAL_MODEL_DIR";
/// Environment override pointing to an explicit `toolchains.lock.json` file.
pub const CORTEX_TOOLCHAINS_LOCKFILE_ENV: &str = "CORTEX_TOOLCHAINS_LOCKFILE";
/// Canonical subdirectory under `$CORTEX_HOME/models/`.
pub const DEFAULT_MODEL_SUBDIR: &str = "multilingual-e5-small";
/// Maximum accepted lockfile size (`1 MiB`).
pub const MAX_LOCKFILE_BYTES: u64 = 1024 * 1024;
/// Maximum accepted neural model weights size (`512 MiB`).
pub const MAX_MODEL_WEIGHTS_BYTES: usize = 512 * 1024 * 1024;

pub const WEIGHTS_FILE_CANDLE: &str = "model.safetensors";
pub const WEIGHTS_FILE_ORT: &str = "model_qint8.onnx";
pub const WEIGHTS_FILE_TRACT: &str = "model_unfused_qint8.onnx";
pub const TOKENIZER_FILE_PRIMARY: &str = "sentencepiece.bpe.model";
pub const TOKENIZER_FILE_FALLBACK: &str = "tokenizer.model";
pub const ORT_DYLIB_FILE: &str = "libonnxruntime.so";
pub const ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64: &str = "libonnxruntime.so:linux-gnu-x86_64";
pub const ORT_DYLIB_PIN_KEY_LINUX_GNU_ARM64: &str = "libonnxruntime.so:linux-gnu-arm64";
pub const PREAD_WEIGHTS_FILE: &str = "word_embeddings.bin";

/// Target arch-qualified Linux GNU ONNX Runtime pin key (`ADR-0007`), or `None` on non-Linux-GNU targets.
#[inline]
pub const fn target_ort_dylib_pin_key() -> Option<&'static str> {
    #[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
    {
        Some(ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64)
    }
    #[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "aarch64"))]
    {
        Some(ORT_DYLIB_PIN_KEY_LINUX_GNU_ARM64)
    }
    #[cfg(not(all(
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        None
    }
}

/// Verified in-memory model weights, parsed tokenizer, and optional verified ORT dylib path.
pub struct VerifiedNeuralArtifacts {
    pub weights_filename: &'static str,
    pub weights_path: PathBuf,
    pub weights_bytes: Vec<u8>,
    pub tokenizer_path: PathBuf,
    pub tokenizer: SpFairseqTokenizer,
    pub ort_dylib_path: Option<PathBuf>,
}

/// Discovery outcome distinguishing clean absence (eligible for `Auto` fallback) from verified readiness.
pub enum ArtifactDiscovery {
    Ready(VerifiedNeuralArtifacts),
    Absent(String),
}

#[derive(Debug, Deserialize)]
struct LockfileEnvelope {
    #[serde(default)]
    models: BTreeMap<String, ModelLockEntry>,
    #[serde(default)]
    tools: BTreeMap<String, ModelLockEntry>,
}

#[derive(Debug, Deserialize)]
struct ModelLockEntry {
    #[serde(default)]
    artifacts: BTreeMap<String, ModelArtifactPin>,
}

#[derive(Debug, Deserialize)]
struct ModelArtifactPin {
    #[serde(default)]
    sha256: String,
}

/// Target-specific primary weights filename for the current OS / libc.
#[inline]
pub const fn target_weights_filename() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        WEIGHTS_FILE_CANDLE
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        WEIGHTS_FILE_ORT
    }
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    {
        WEIGHTS_FILE_TRACT
    }
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "linux", target_env = "gnu"),
        all(target_os = "linux", target_env = "musl")
    )))]
    {
        WEIGHTS_FILE_CANDLE
    }
}

/// Returns `true` iff `digest` is a pinned 64-character ASCII hexadecimal `SHA-256` digest.
#[inline]
pub fn is_valid_pinned_sha256(digest: &str) -> bool {
    let trimmed = digest.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Resolve the target `multilingual-e5-small` model directory from explicit override,
/// `CORTEX_NEURAL_MODEL_DIR`, or `$CORTEX_HOME/models/multilingual-e5-small`.
pub fn resolve_model_dir(opts: &EmbedderResolveOptions) -> PathBuf {
    if let Some(dir) = opts.model_dir_override.as_ref() {
        return dir.clone();
    }
    if let Some(env_dir) = std::env::var_os(CORTEX_NEURAL_MODEL_DIR_ENV).filter(|v| !v.is_empty()) {
        return PathBuf::from(env_dir);
    }
    opts.cortex_home.join("models").join(DEFAULT_MODEL_SUBDIR)
}

/// Resolve candidate `toolchains.lock.json` path (`explicit` -> `CORTEX_TOOLCHAINS_LOCKFILE` ->
/// `<model_dir>/toolchains.lock.json` -> `<cortex_home>/toolchains.lock.json`).
///
/// Untrusted CWD `./toolchains.lock.json` fallback is intentionally prohibited (`ADR-0007`).
pub fn resolve_lockfile_path(
    opts: &EmbedderResolveOptions,
    model_dir: &Path,
) -> Option<PathBuf> {
    if let Some(p) = opts.lockfile_path.as_ref() {
        return Some(p.clone());
    }
    if let Some(env_p) =
        std::env::var_os(CORTEX_TOOLCHAINS_LOCKFILE_ENV).filter(|v| !v.is_empty())
    {
        return Some(PathBuf::from(env_p));
    }
    let candidates = [
        model_dir.join("toolchains.lock.json"),
        opts.cortex_home.join("toolchains.lock.json"),
    ];
    candidates
        .into_iter()
        .find(|p| fs::symlink_metadata(p).is_ok())
}

fn verify_private_dir_strict(path: &Path, euid: u32, label: &str) -> Result<(), String> {
    verify_no_symlink_chain_full(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {label} `{}`: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink or non-directory {label} `{}`",
            path.display()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if meta.uid() != euid || (mode & 0o077) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {label} `{}` must be mode 0700 owned by UID {euid} (found mode={mode:04o}, uid={})",
            path.display(),
            meta.uid()
        ));
    }
    Ok(())
}

fn verify_private_file_meta_strict(
    path: &Path,
    meta: &fs::Metadata,
    euid: u32,
    label: &str,
) -> Result<(), String> {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink or non-regular {label} `{}`",
            path.display()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if meta.uid() != euid || (mode & 0o077) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {label} `{}` must be mode 0600 owned by UID {euid} (found mode={mode:04o}, uid={})",
            path.display(),
            meta.uid()
        ));
    }
    Ok(())
}

/// Parse pinned `multilingual-e5-small` artifact SHA-256 digests from `toolchains.lock.json`
/// (`O_NOFOLLOW | O_NONBLOCK`, full symlink-chain check, `0600` EUID-owned, `<= 1 MiB`).
pub fn load_model_sha256_pins_nofollow(
    lockfile_path: &Path,
) -> Result<BTreeMap<String, String>, String> {
    let euid = current_euid();
    verify_no_symlink_chain_full(lockfile_path)?;
    let sym = fs::symlink_metadata(lockfile_path).map_err(|e| {
        format!(
            "cannot stat lockfile `{}`: {e}",
            lockfile_path.display()
        )
    })?;
    verify_private_file_meta_strict(lockfile_path, &sym, euid, "lockfile")?;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lockfile_path)
        .map_err(|e| {
            format!(
                "cannot open lockfile `{}` with O_NOFOLLOW: {e}",
                lockfile_path.display()
            )
        })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("metadata failed on `{}`: {e}", lockfile_path.display()))?;
    verify_private_file_meta_strict(lockfile_path, &meta, euid, "lockfile")?;
    if meta.len() > MAX_LOCKFILE_BYTES {
        return Err(format!(
            "lockfile `{}` exceeds {MAX_LOCKFILE_BYTES}-byte cap",
            lockfile_path.display()
        ));
    }

    let mut raw = String::new();
    (&mut file)
        .take(MAX_LOCKFILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed reading lockfile `{}`: {e}", lockfile_path.display()))?;
    if raw.len() as u64 > MAX_LOCKFILE_BYTES {
        return Err(format!(
            "lockfile `{}` exceeded {MAX_LOCKFILE_BYTES}-byte cap during read",
            lockfile_path.display()
        ));
    }

    let parsed: LockfileEnvelope = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "invalid JSON in lockfile `{}`: {e}",
            lockfile_path.display()
        )
    })?;

    let mut pins = BTreeMap::new();
    for map in [&parsed.tools, &parsed.models] {
        if let Some(entry) = map.get(DEFAULT_MODEL_SUBDIR) {
            for (name, pin) in &entry.artifacts {
                pins.insert(name.clone(), pin.sha256.trim().to_string());
            }
        }
    }
    Ok(pins)
}

fn check_regular_file_status_nofollow(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot stat `{}`: {e}", path.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked model artifact `{}`",
                    path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: model artifact `{}` is not a regular file",
                    path.display()
                ));
            }
            Ok(true)
        }
    }
}

fn check_private_regular_file_status_nofollow(
    path: &Path,
    euid: u32,
    label: &str,
) -> Result<bool, String> {
    verify_no_symlink_chain_full(path)?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot stat `{}`: {e}", path.display())),
        Ok(meta) => {
            verify_private_file_meta_strict(path, &meta, euid, label)?;
            Ok(true)
        }
    }
}

fn lookup_pinned_sha256<'a>(
    pins: &'a BTreeMap<String, String>,
    keys: &[&str],
    artifact_label: &str,
    lockfile_path: &Path,
) -> Result<&'a str, String> {
    for &key in keys {
        if let Some(raw) = pins.get(key) {
            let trimmed = raw.trim();
            if !is_valid_pinned_sha256(trimmed) {
                return Err(format!(
                    "CORTEX_ERR_CHECKSUM_MISMATCH: unpinned or placeholder SHA-256 for `{artifact_label}` (`{key}` = `{trimmed}`) in `{}`",
                    lockfile_path.display()
                ));
            }
            return Ok(trimmed);
        }
    }
    Err(format!(
        "CORTEX_ERR_CHECKSUM_MISMATCH: missing pinned SHA-256 entry for `{artifact_label}` in `{}`",
        lockfile_path.display()
    ))
}

/// Look up the pinned Linux GNU ONNX Runtime `libonnxruntime.so` SHA-256 digest:
/// checks arch-qualified key (`libonnxruntime.so:linux-gnu-{x86_64,arm64}`) FIRST,
/// falling back to flat `libonnxruntime.so` only when the arch-qualified key is absent.
pub fn lookup_ort_dylib_sha256<'a>(
    pins: &'a BTreeMap<String, String>,
    arch_key: Option<&str>,
    lockfile_path: &Path,
) -> Result<&'a str, String> {
    if let Some(qualified) = arch_key {
        lookup_pinned_sha256(pins, &[qualified, ORT_DYLIB_FILE], ORT_DYLIB_FILE, lockfile_path)
    } else {
        lookup_pinned_sha256(pins, &[ORT_DYLIB_FILE], ORT_DYLIB_FILE, lockfile_path)
    }
}

/// Discover and fail-closed SHA-256-verify local neural `multilingual-e5-small` artifacts.
pub fn discover_neural_artifacts(
    opts: &EmbedderResolveOptions,
) -> Result<ArtifactDiscovery, String> {
    let euid = current_euid();
    let model_dir = resolve_model_dir(opts);
    verify_no_symlink_chain_full(&model_dir)?;
    match fs::symlink_metadata(&model_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ArtifactDiscovery::Absent(format!(
                "model directory `{}` does not exist",
                model_dir.display()
            )));
        }
        Err(e) => {
            return Err(format!(
                "cannot stat model directory `{}`: {e}",
                model_dir.display()
            ));
        }
        Ok(_) => {
            verify_private_dir_strict(&model_dir, euid, "model directory")?;
            let models_root = opts.cortex_home.join("models");
            if model_dir.starts_with(&models_root) {
                verify_private_dir_strict(&opts.cortex_home, euid, "CORTEX_HOME")?;
                verify_private_dir_strict(&models_root, euid, "models root")?;
            }
        }
    }

    let weights_name = target_weights_filename();
    let weights_path = model_dir.join(weights_name);
    let tok_primary = model_dir.join(TOKENIZER_FILE_PRIMARY);
    let tok_fallback = model_dir.join(TOKENIZER_FILE_FALLBACK);

    let has_weights =
        check_private_regular_file_status_nofollow(&weights_path, euid, "model weights")?;
    let has_tok_primary =
        check_private_regular_file_status_nofollow(&tok_primary, euid, "model tokenizer")?;
    let has_tok_fallback = if has_tok_primary {
        false
    } else {
        check_private_regular_file_status_nofollow(&tok_fallback, euid, "model tokenizer")?
    };
    let has_tokenizer = has_tok_primary || has_tok_fallback;

    if !has_weights && !has_tokenizer {
        return Ok(ArtifactDiscovery::Absent(format!(
            "no `{weights_name}` or `{TOKENIZER_FILE_PRIMARY}` found under `{}`",
            model_dir.display()
        )));
    }

    if !has_weights {
        return Err(format!(
            "incomplete neural model directory `{}`: tokenizer present but required weights `{weights_name}` are missing",
            model_dir.display()
        ));
    }
    if !has_tokenizer {
        return Err(format!(
            "incomplete neural model directory `{}`: `{weights_name}` present but `{TOKENIZER_FILE_PRIMARY}` is missing",
            model_dir.display()
        ));
    }

    #[cfg(not(feature = "embed-runtime"))]
    {
        Ok(ArtifactDiscovery::Absent(
            "binary built without `embed-runtime` feature".to_string(),
        ))
    }

    #[cfg(feature = "embed-runtime")]
    {
        let (tok_path, tok_key) = if has_tok_primary {
            (tok_primary, TOKENIZER_FILE_PRIMARY)
        } else {
            (tok_fallback, TOKENIZER_FILE_FALLBACK)
        };

        let lockfile_path = resolve_lockfile_path(opts, &model_dir).ok_or_else(|| {
            format!(
                "CORTEX_ERR_CHECKSUM_MISMATCH: model files exist in `{}` but no `toolchains.lock.json` was found to verify SHA-256 digests",
                model_dir.display()
            )
        })?;
        let pins = load_model_sha256_pins_nofollow(&lockfile_path)?;

        let expected_weights_sha =
            lookup_pinned_sha256(&pins, &[weights_name], weights_name, &lockfile_path)?;
        let expected_tok_sha = lookup_pinned_sha256(
            &pins,
            &[tok_key, TOKENIZER_FILE_PRIMARY, TOKENIZER_FILE_FALLBACK],
            tok_key,
            &lockfile_path,
        )?;

        let weights_bytes = read_file_verified_sha256_nofollow(
            &weights_path,
            expected_weights_sha,
            MAX_MODEL_WEIGHTS_BYTES,
        )
        .map_err(|e| format_verified_read_err("weights", &weights_path, &e))?;

        let tok_bytes = read_file_verified_sha256_nofollow(
            &tok_path,
            expected_tok_sha,
            MAX_SENTENCEPIECE_MODEL_BYTES,
        )
        .map_err(|e| format_verified_read_err("tokenizer", &tok_path, &e))?;

        let tokenizer = SpFairseqTokenizer::from_sentencepiece_model_bytes(&tok_bytes).map_err(|e| {
            format!(
                "failed parsing verified SentencePiece model `{}`: {e}",
                tok_path.display()
            )
        })?;

        let ort_dylib_path = resolve_verified_ort_dylib(&model_dir, &pins, &lockfile_path, euid)?;

        Ok(ArtifactDiscovery::Ready(VerifiedNeuralArtifacts {
            weights_filename: weights_name,
            weights_path,
            weights_bytes,
            tokenizer_path: tok_path,
            tokenizer,
            ort_dylib_path,
        }))
    }
}

#[cfg(feature = "embed-runtime")]
fn format_verified_read_err(label: &str, path: &Path, err: &str) -> String {
    if err.contains("POLICY_TAMPER_DETECTED") || err.contains("refusing symlink") {
        format!("POLICY_TAMPER_DETECTED: {label} `{}`: {err}", path.display())
    } else {
        format!("CORTEX_ERR_CHECKSUM_MISMATCH: {label} `{}`: {err}", path.display())
    }
}

#[cfg(feature = "embed-runtime")]
fn resolve_verified_ort_dylib(
    model_dir: &Path,
    pins: &BTreeMap<String, String>,
    lockfile_path: &Path,
    euid: u32,
) -> Result<Option<PathBuf>, String> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let dylib_path = model_dir.join(ORT_DYLIB_FILE);
        if !check_private_regular_file_status_nofollow(&dylib_path, euid, "ORT dylib")? {
            return Err(format!(
                "missing required Linux GNU ONNX Runtime library `{}`",
                dylib_path.display()
            ));
        }
        let expected_dylib_sha =
            lookup_ort_dylib_sha256(pins, target_ort_dylib_pin_key(), lockfile_path)?;
        verify_file_sha256_nofollow(&dylib_path, expected_dylib_sha)
            .map_err(|e| format_verified_read_err("ORT dylib", &dylib_path, &e))?;
        Ok(Some(dylib_path))
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        let _ = (
            model_dir,
            pins,
            lockfile_path,
            euid,
            verify_file_sha256_nofollow,
            ORT_DYLIB_FILE,
        );
        Ok(None)
    }
}

pub(crate) fn has_local_neural_model_files(
    model_dir: &Path,
    weights_filename: &str,
    require_ort_dylib: bool,
) -> bool {
    let has_weights =
        check_regular_file_status_nofollow(&model_dir.join(weights_filename)).unwrap_or(false);
    let has_tok = check_regular_file_status_nofollow(&model_dir.join(TOKENIZER_FILE_PRIMARY))
        .unwrap_or(false)
        || check_regular_file_status_nofollow(&model_dir.join(TOKENIZER_FILE_FALLBACK))
            .unwrap_or(false);
    let has_ort = if require_ort_dylib {
        check_regular_file_status_nofollow(&model_dir.join(ORT_DYLIB_FILE)).unwrap_or(false)
    } else {
        true
    };
    has_weights && has_tok && has_ort
}

/// Fast, zero-I/O metadata-only probe predicting the local workspace embedder `model_id`
/// for a specific [`super::EmbedderSelectionMode`] (`StatelessZeroDb` safe: 0 SQLite opens,
/// 0 weight reads, 0 ML initializations).
pub fn detect_expected_local_model_id_for_mode(
    cortex_home: &Path,
    mode: super::EmbedderSelectionMode,
) -> &'static str {
    match mode {
        super::EmbedderSelectionMode::Deterministic => cortex_core::MODEL_ID_DETERMINISTIC,
        super::EmbedderSelectionMode::Neural => cortex_core::active_quant_profile_id(),
        super::EmbedderSelectionMode::Auto => {
            let opts = EmbedderResolveOptions::for_cortex_home(
                cortex_home.to_path_buf(),
                super::EmbedderSelectionMode::Auto,
            );
            if cfg!(feature = "embed-runtime") {
                let model_dir = resolve_model_dir(&opts);
                let require_ort = cfg!(all(target_os = "linux", target_env = "gnu"));
                if has_local_neural_model_files(&model_dir, target_weights_filename(), require_ort) {
                    return cortex_core::active_quant_profile_id();
                }
            }

            let mut pread_dirs: Vec<PathBuf> = Vec::new();
            if let Some(env_raw) =
                std::env::var_os(CORTEX_EMBED_WEIGHTS_ENV).filter(|v| !v.is_empty())
            {
                let p = PathBuf::from(env_raw);
                if let Ok(meta) = fs::symlink_metadata(&p)
                    && !meta.file_type().is_symlink()
                {
                    if meta.file_type().is_dir() {
                        pread_dirs.push(p);
                    } else if let Some(parent) = p.parent() {
                        pread_dirs.push(parent.to_path_buf());
                    }
                }
            }
            pread_dirs.push(cortex_home.join("toolchains").join(DEFAULT_MODEL_SUBDIR));
            for dir in pread_dirs {
                if check_regular_file_status_nofollow(&dir.join(PREAD_WEIGHTS_FILE))
                    .unwrap_or(false)
                    && (check_regular_file_status_nofollow(&dir.join(TOKENIZER_FILE_PRIMARY))
                        .unwrap_or(false)
                        || check_regular_file_status_nofollow(&dir.join(TOKENIZER_FILE_FALLBACK))
                            .unwrap_or(false))
                {
                    return cortex_core::MODEL_ID_PREAD_TABLE;
                }
            }
            cortex_core::MODEL_ID_DETERMINISTIC
        }
    }
}

/// Fast, zero-I/O metadata-only probe predicting the local workspace embedder `model_id`
/// respecting `CORTEX_EMBEDDER` (`StatelessZeroDb` safe: 0 SQLite opens, 0 weight reads).
pub fn detect_expected_local_model_id(cortex_home: &Path) -> &'static str {
    let mode = super::resolve_embedder_selection_mode(None)
        .unwrap_or(super::EmbedderSelectionMode::Auto);
    detect_expected_local_model_id_for_mode(cortex_home, mode)
}

/// Optional `Auto`-mode fallback to `PreadTableEmbedder` (`word_embeddings.bin` + `tokenizer.model`).
/// If a SHA-256 pin for `word_embeddings.bin` exists in `toolchains.lock.json`, verification fails closed.
pub fn try_resolve_pread_table_embedder(
    opts: &EmbedderResolveOptions,
) -> Result<Option<Arc<dyn Embedder>>, String> {
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    if let Some(env_raw) = std::env::var_os(CORTEX_EMBED_WEIGHTS_ENV).filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_raw);
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked {CORTEX_EMBED_WEIGHTS_ENV} `{}`",
                    p.display()
                ));
            }
            if meta.file_type().is_dir() {
                candidate_dirs.push(p);
            } else if let Some(parent) = p.parent() {
                candidate_dirs.push(parent.to_path_buf());
            }
        }
    }
    if let Some(db_parent) = opts.db_parent_dir.as_ref() {
        candidate_dirs.push(db_parent.join("toolchains").join(DEFAULT_MODEL_SUBDIR));
    }
    candidate_dirs.push(opts.cortex_home.join("toolchains").join(DEFAULT_MODEL_SUBDIR));

    for dir in candidate_dirs {
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let weights = dir.join(PREAD_WEIGHTS_FILE);
        let tok = if fs::symlink_metadata(dir.join(TOKENIZER_FILE_PRIMARY)).is_ok() {
            dir.join(TOKENIZER_FILE_PRIMARY)
        } else {
            dir.join(TOKENIZER_FILE_FALLBACK)
        };
        if !check_regular_file_status_nofollow(&weights)?
            || !check_regular_file_status_nofollow(&tok)?
        {
            continue;
        }

        if let Some(lock_path) = resolve_lockfile_path(opts, &dir) {
            let pins = load_model_sha256_pins_nofollow(&lock_path)?;
            if let Some(raw_pin) = pins.get(PREAD_WEIGHTS_FILE) {
                let expected = raw_pin.trim();
                if !is_valid_pinned_sha256(expected) {
                    return Err(format!(
                        "CORTEX_ERR_CHECKSUM_MISMATCH: unpinned SHA-256 for `{PREAD_WEIGHTS_FILE}` in `{}`",
                        lock_path.display()
                    ));
                }
                let tok_pin = pins
                    .get(TOKENIZER_FILE_PRIMARY)
                    .or_else(|| pins.get(TOKENIZER_FILE_FALLBACK))
                    .map(String::as_str)
                    .filter(|s| is_valid_pinned_sha256(s));
                let emb = PreadTableEmbedder::open_verified_sha256(&weights, expected, &tok, tok_pin)
                    .map_err(|e| format!("failed verifying PreadTableEmbedder: {e}"))?;
                return Ok(Some(Arc::new(emb)));
            }
        }

        let emb = PreadTableEmbedder::open_nofollow(&weights, &tok)
            .map_err(|e| format!("failed opening PreadTableEmbedder at `{}`: {e}", dir.display()))?;
        return Ok(Some(Arc::new(emb)));
    }
    Ok(None)
}
