//! `cortex spec-to-adr` (EARS Markdown -> `PROVISIONAL` ADR) and
//! `cortex devcontainer init` (`.devcontainer/devcontainer.json` + `Dockerfile.scip`)
//! CLI command implementations (`P1-DEVFLOW`).

#![forbid(unsafe_code)]

use cortex_core::ears_spec::{parse_ears_spec_markdown, render_provisional_adr_from_ears};
use cortex_core::path_globs::extract_path_globs_from_text;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::is_ci_protected_tamper_path;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Maximum input specification Markdown size (`1 MiB`).
pub const MAX_SPEC_MARKDOWN_BYTES: usize = 1024 * 1024;

fn read_regular_nofollow_capped(path: &Path, max_bytes: usize) -> io::Result<String> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing non-regular file: {}", path.display()),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds {max_bytes} bytes limit: {}", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file read exceeded {max_bytes} bytes limit: {}", path.display()),
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("non-UTF8 file: {e}")))
}

fn write_regular_nofollow(path: &Path, content: &str) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to write through symlink `{}`", path.display()),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW);
    let mut file = opts.open(path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()
}

fn is_protected_target_path(target: &Path) -> bool {
    let raw = target.to_string_lossy();
    if is_ci_protected_tamper_path(&raw) {
        return true;
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Ok(rel) = target.strip_prefix(&cwd) {
            if is_ci_protected_tamper_path(&rel.to_string_lossy()) {
                return true;
            }
        }
    }
    false
}

fn ensure_safe_output_dir(dir: &Path) -> Result<(), (CanonicalExitCode, String)> {
    if is_protected_target_path(dir) {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: refusing to write into protected path `{}`",
                dir.display()
            ),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: output directory `{}` must not be a symlink",
                    dir.display()
                ),
            ));
        }
        if !meta.file_type().is_dir() {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("output target `{}` is not a directory", dir.display()),
            ));
        }
    } else {
        fs::create_dir_all(dir).map_err(|e| {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("failed creating output directory `{}`: {e}", dir.display()),
            )
        })?;
    }
    Ok(())
}

fn derive_adr_uid(spec_path: &Path, explicit_uid: Option<String>) -> Result<String, String> {
    if let Some(raw) = explicit_uid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if raw.contains('/')
            || raw.contains('\\')
            || raw.contains("..")
            || raw.bytes().any(|b| b == 0)
        {
            return Err(format!("invalid ADR UID `{raw}`"));
        }
        return Ok(raw.to_string());
    }
    let stem = spec_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("SPEC");
    let cleaned: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        Ok("ADR-SPEC-001".to_string())
    } else if trimmed.starts_with("ADR-") || trimmed.starts_with("DEC-") {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("ADR-{trimmed}"))
    }
}

fn derive_spec_title(raw_spec: &str, uid: &str) -> String {
    for line in raw_spec.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('#') {
            let clean = rest.trim_start_matches('#').trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
    }
    format!("EARS Specification {uid}")
}

/// Parse an EARS Markdown specification via `O_NOFOLLOW` (`<= 1 MiB`) and emit a `PROVISIONAL`
/// ADR Markdown file at `out_dir/<uid>.md`.
pub fn run_spec_to_adr_cli_impl(
    spec_path: PathBuf,
    uid: Option<String>,
    out_dir: PathBuf,
    path_globs: Vec<String>,
    emit_json: bool,
) -> ExitCode {
    let resolved_uid = match derive_adr_uid(&spec_path, uid) {
        Ok(u) => u,
        Err(msg) => {
            eprintln!("cortex spec-to-adr: {msg}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    if is_protected_target_path(&out_dir) {
        eprintln!(
            "POLICY_TAMPER_DETECTED: refusing protected output directory `{}`",
            out_dir.display()
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let out_file = out_dir.join(format!("{resolved_uid}.md"));
    if is_protected_target_path(&out_file) {
        eprintln!(
            "POLICY_TAMPER_DETECTED: refusing protected output file `{}`",
            out_file.display()
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let raw_spec = match read_regular_nofollow_capped(&spec_path, MAX_SPEC_MARKDOWN_BYTES) {
        Ok(s) => s,
        Err(e) => {
            if e.raw_os_error() == Some(libc::ELOOP) {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: symlink rejected on spec path `{}`: {e}",
                    spec_path.display()
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            eprintln!(
                "cortex spec-to-adr failed reading `{}`: {e}",
                spec_path.display()
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let reqs = parse_ears_spec_markdown(&raw_spec);
    if reqs.is_empty() {
        eprintln!(
            "cortex spec-to-adr: 0 EARS requirements found in `{}`",
            spec_path.display()
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if let Err((code, msg)) = ensure_safe_output_dir(&out_dir) {
        eprintln!("cortex spec-to-adr: {msg}");
        return ExitCode::from(code);
    }

    let mut merged_globs = extract_path_globs_from_text(&raw_spec);
    for g in path_globs {
        let clean = g.trim().to_string();
        if !clean.is_empty() && !merged_globs.contains(&clean) {
            merged_globs.push(clean);
        }
    }

    let spec_title = derive_spec_title(&raw_spec, &resolved_uid);
    let now_iso = monotonic_iso8601_utc();
    let adr_markdown = render_provisional_adr_from_ears(
        &spec_title,
        &reqs,
        &resolved_uid,
        &merged_globs,
        &now_iso,
    );

    if let Err(e) = write_regular_nofollow(&out_file, &adr_markdown) {
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
        {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        eprintln!(
            "cortex spec-to-adr failed writing `{}`: {e}",
            out_file.display()
        );
        return ExitCode::from(code);
    }

    if emit_json {
        println!(
            "{}",
            json!({
                "uid": resolved_uid,
                "title": spec_title,
                "epistemic_status": "PROVISIONAL",
                "reversibility": "two_way_door",
                "requirements_count": reqs.len(),
                "path_globs": merged_globs,
                "output_path": out_file.display().to_string(),
            })
        );
    } else {
        println!(
            "cortex spec-to-adr: wrote PROVISIONAL ADR `{}` ({} EARS requirement(s)) to {}",
            resolved_uid,
            reqs.len(),
            out_file.display()
        );
    }

    ExitCode::from(EXIT_OK)
}

/// Render the canonical `.devcontainer/devcontainer.json` and `.devcontainer/Dockerfile.scip`
/// templates for non-root (`uid=1000`), offline-capable Rust + SCIP development.
pub fn render_devcontainer_templates() -> BTreeMap<&'static str, String> {
    let mut templates = BTreeMap::new();

    let devcontainer_json = serde_json::to_string_pretty(&json!({
        "name": "CORTEX-OS SCIP & Governance Devcontainer",
        "build": {
            "dockerfile": "Dockerfile.scip",
            "context": ".."
        },
        "remoteUser": "cortex",
        "containerUser": "cortex",
        "updateRemoteUserUID": true,
        "containerEnv": {
            "CORTEX_EGRESS_MODE": "strictly_local",
            "CORTEX_SCIP_OFFLINE": "1",
            "CORTEX_TOOLCHAIN_LOCK": "toolchains.lock.json",
            "RUST_BACKTRACE": "1"
        },
        "mounts": [
            "source=${localWorkspaceFolder}/.cortex,target=${containerWorkspaceFolder}/.cortex,type=bind,readonly"
        ],
        "customizations": {
            "cortex": {
                "uid": 1000,
                "readonly_governance_dirs": [".cortex", "_genesis", "profiles"],
                "auth_guidance": "Per-worktree capability token is isolated at .git/cortex/ws_cap.token (mode 0600); never commit tokens or mount host ~/.ssh keys writable."
            }
        }
    }))
    .expect("valid static devcontainer JSON");

    let dockerfile_scip = r#"# CORTEX-OS Reproducible Rust + SCIP Devcontainer (`P1-DEVFLOW`)
# Security invariants:
# - Non-root execution (`uid=1000`, `gid=1000`, user `cortex`)
# - Read-only `.cortex` governance rules & `.git/cortex/ws_cap.token` (`0600`) auth isolation
FROM rust:1.85-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    CORTEX_EGRESS_MODE=strictly_local \
    CORTEX_SCIP_OFFLINE=1 \
    CORTEX_TOOLCHAIN_LOCK=toolchains.lock.json \
    CARGO_HOME=/home/cortex/.cargo \
    RUSTUP_HOME=/home/cortex/.rustup \
    PATH="/home/cortex/.cargo/bin:/opt/cortex-scip/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
        openssh-client \
        pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 cortex \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash cortex \
    && install -d -m 0755 -o 1000 -g 1000 /opt/cortex-scip/bin /workspace

# Read-only `.cortex` & auth guidance:
# Mount `.cortex` read-only (`type=bind,readonly`) so container processes cannot tamper with
# AST/SCIP policy rules. Keep `.git/cortex/ws_cap.token` at mode `0600` owned by `uid=1000`.
USER 1000:1000
WORKDIR /workspace
"#
    .to_string();

    templates.insert(".devcontainer/devcontainer.json", devcontainer_json);
    templates.insert(".devcontainer/Dockerfile.scip", dockerfile_scip);
    templates
}

/// Emit or write `.devcontainer/devcontainer.json` and `.devcontainer/Dockerfile.scip`.
pub fn run_devcontainer_init_cli_impl(
    out_dir: Option<PathBuf>,
    dry_run: bool,
    emit_json: bool,
) -> ExitCode {
    let templates = render_devcontainer_templates();
    let target_dir = out_dir.unwrap_or_else(|| PathBuf::from(".devcontainer"));

    if dry_run {
        if emit_json {
            println!(
                "{}",
                json!({
                    "dry_run": true,
                    "target_dir": target_dir.display().to_string(),
                    "templates": templates,
                })
            );
        } else {
            for (name, body) in &templates {
                println!("=== {name} ===\n{body}\n");
            }
        }
        return ExitCode::from(EXIT_OK);
    }

    if let Err((code, msg)) = ensure_safe_output_dir(&target_dir) {
        eprintln!("cortex devcontainer init: {msg}");
        return ExitCode::from(code);
    }

    let mut written_files = Vec::new();
    for (template_key, content) in &templates {
        let file_name = template_key
            .strip_prefix(".devcontainer/")
            .unwrap_or(template_key);
        let dest_path = target_dir.join(file_name);
        if is_protected_target_path(&dest_path) {
            eprintln!(
                "POLICY_TAMPER_DETECTED: refusing protected devcontainer destination `{}`",
                dest_path.display()
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        if let Err(e) = write_regular_nofollow(&dest_path, content) {
            let code = if e.raw_os_error() == Some(libc::ELOOP)
                || e.kind() == io::ErrorKind::PermissionDenied
            {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            eprintln!(
                "cortex devcontainer init failed writing `{}`: {e}",
                dest_path.display()
            );
            return ExitCode::from(code);
        }
        written_files.push(dest_path.display().to_string());
    }

    if emit_json {
        println!(
            "{}",
            json!({
                "dry_run": false,
                "target_dir": target_dir.display().to_string(),
                "written_files": written_files,
            })
        );
    } else {
        println!(
            "cortex devcontainer init: wrote {} file(s) to {}",
            written_files.len(),
            target_dir.display()
        );
    }

    ExitCode::from(EXIT_OK)
}
