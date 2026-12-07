//! `cortex spec-to-adr` (EARS Markdown -> `PROVISIONAL` ADR) and
//! `cortex devcontainer init` (`.devcontainer/devcontainer.json` + `Dockerfile.scip`)
//! CLI command implementations (`P1-DEVFLOW`).

#![forbid(unsafe_code)]

use super::common::validate_safe_cli_output_path;
use cortex_core::ears_spec::{
    EarsRequirement, infer_ears_reversibility_from_constitution, parse_ears_spec_markdown,
    render_provisional_adr_from_ears_with_reversibility,
};
use cortex_core::exocortex::Constitution;
use cortex_core::fs_safe::{read_to_string_nofollow, write_atomic_nofollow_mode};
use cortex_core::path_globs::extract_path_globs_from_text;
use cortex_core::policy_ratchet::{
    POLICY_LOCK_FILENAME, check_required_axioms, verify_policy_lock_nofollow,
};
use cortex_core::schema::Reversibility;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::monotonic_iso8601_utc;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Maximum input specification Markdown size (`1 MiB`).
pub const MAX_SPEC_MARKDOWN_BYTES: usize = 1024 * 1024;

fn read_regular_nofollow_capped(path: &Path, max_bytes: usize) -> io::Result<String> {
    read_to_string_nofollow(path, max_bytes)
}

fn write_regular_nofollow(path: &Path, content: &str) -> io::Result<()> {
    write_atomic_nofollow_mode(path, content.as_bytes(), 0o644, 0o755)
}

fn is_protected_target_path(target: &Path) -> bool {
    validate_safe_cli_output_path(target, None).is_err()
}

fn ensure_safe_output_dir(dir: &Path) -> Result<(), (CanonicalExitCode, String)> {
    if let Err((_, msg)) = validate_safe_cli_output_path(dir, None) {
        return Err((CanonicalExitCode::PolicyTamperDetected, msg));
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

fn find_workspace_root_for_spec(out_dir: &Path, spec_path: &Path) -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok();
    let anchor = if out_dir.is_absolute() {
        out_dir.to_path_buf()
    } else if let Some(ref c) = cwd {
        c.join(out_dir)
    } else {
        out_dir.to_path_buf()
    };
    let mut candidates = vec![anchor];
    if spec_path.is_absolute()
        && let Some(parent) = spec_path.parent()
        && !candidates.iter().any(|p| p == parent)
    {
        candidates.push(parent.to_path_buf());
    }
    for base in candidates {
        let mut cur = base;
        for _ in 0..32 {
            let has_genesis =
                fs::symlink_metadata(cur.join("_genesis").join("constitution.yaml")).is_ok();
            let has_policy = fs::symlink_metadata(cur.join(POLICY_LOCK_FILENAME)).is_ok();
            if has_genesis || has_policy {
                return Some(cur);
            }
            if fs::symlink_metadata(cur.join(".git")).is_ok() {
                // Stop at enclosing Git repository root without leaking across outer dirs.
                break;
            }
            if !cur.pop() {
                break;
            }
        }
    }
    None
}

/// Resolve EARS ADR reversibility strictly from an **on-disk** workspace `_genesis/constitution.yaml`
/// (`DF-314-33`), propagating `verify_policy_lock_nofollow` errors fail-closed (`ADR-0003`) and
/// NEVER escalating from synthetic `Constitution::default_profile()`.
fn resolve_workspace_spec_reversibility(
    out_dir: &Path,
    spec_path: &Path,
    spec_title: &str,
    reqs: &[EarsRequirement],
) -> Result<Reversibility, (CanonicalExitCode, String)> {
    let Some(ws_root) = find_workspace_root_for_spec(out_dir, spec_path) else {
        return Ok(Reversibility::TwoWayDoor);
    };
    let lock_opt = match verify_policy_lock_nofollow(&ws_root) {
        Ok(lock) => lock,
        Err(msg) => return Err((CanonicalExitCode::PolicyTamperDetected, msg)),
    };
    let (constitution, from_disk) = Constitution::load_from_workspace(&ws_root).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::PermissionDenied {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        (
            code,
            format!(
                "failed loading workspace constitution from `{}`: {e}",
                ws_root.display()
            ),
        )
    })?;
    if !from_disk {
        return Ok(Reversibility::TwoWayDoor);
    }
    if let Some(lock) = lock_opt {
        let axiom_violations = check_required_axioms(&lock.effective_controls, &constitution);
        if !axiom_violations.is_empty() {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {}", axiom_violations.join("; ")),
            ));
        }
    }
    Ok(infer_ears_reversibility_from_constitution(
        spec_title,
        reqs,
        &constitution,
    ))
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
    if let Err(msg) = ensure_human_non_subagent_process("cortex spec to-adr") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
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

    let spec_title = derive_spec_title(&raw_spec, &resolved_uid);
    let reversibility =
        match resolve_workspace_spec_reversibility(&out_dir, &spec_path, &spec_title, &reqs) {
            Ok(rev) => rev,
            Err((code, msg)) => {
                eprintln!("cortex spec-to-adr: {msg}");
                return ExitCode::from(code);
            }
        };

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

    let now_iso = monotonic_iso8601_utc();
    let adr_markdown = render_provisional_adr_from_ears_with_reversibility(
        &spec_title,
        &reqs,
        &resolved_uid,
        &merged_globs,
        &now_iso,
        reversibility,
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
                "reversibility": reversibility.as_str(),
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
                "readonly_governance_dirs": [".cortex", "_genesis"],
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
    if let Err(msg) = ensure_human_non_subagent_process("cortex devcontainer init") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::adr_registry::lint_adr_markdown;
    use cortex_core::policy_ratchet::{
        PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
    };

    #[test]
    fn df31433_spec_reversibility_requires_ondisk_constitution_and_fails_closed_on_tampered_lock() {
        let base = std::env::temp_dir().join(format!("cx-spec-df31433-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // 1. Temp dir WITHOUT `_genesis/constitution.yaml` MUST stay `TwoWayDoor` (never default_profile).
        let bare = base.join("bare");
        fs::create_dir_all(&bare).expect("mkdir bare");
        let spec_md = "# Payment Auth SQL Boundary\n- THE payment-gateway SHALL forbid raw SQL concatenation at auth boundaries.\n";
        let reqs = parse_ears_spec_markdown(spec_md);
        let bare_rev = resolve_workspace_spec_reversibility(
            &bare.join("docs/adr"),
            &bare.join("spec.md"),
            "Payment Auth SQL Boundary",
            &reqs,
        )
        .expect("bare dir resolves cleanly");
        assert_eq!(bare_rev, Reversibility::TwoWayDoor);

        // 2. Workspace WITH on-disk `_genesis/constitution.yaml` & intact `policy.lock.json` escalates to `OneWayDoor`
        //    and renders a lint-clean (`0` errors, `0` warnings) PROVISIONAL ADR.
        let ws = base.join("ws");
        fs::create_dir_all(ws.join(".git")).expect("mkdir .git");
        let constitution = Constitution::default_profile();
        constitution
            .write_to_workspace_nofollow(&ws)
            .expect("write constitution");
        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let lock = compute_policy_lock(&ws, &controls, &["template:balanced".to_string()])
            .expect("compute policy lock");
        write_policy_lock_nofollow(&ws, &lock).expect("write policy lock");

        let ws_rev = resolve_workspace_spec_reversibility(
            &ws.join("docs/adr"),
            &ws.join("specs/payment.md"),
            "Payment Auth SQL Boundary",
            &reqs,
        )
        .expect("sealed workspace resolves cleanly");
        assert_eq!(ws_rev, Reversibility::OneWayDoor);

        let rendered = render_provisional_adr_from_ears_with_reversibility(
            "Payment Auth SQL Boundary",
            &reqs,
            "ADR-PAY-009",
            &["crates/payment/**".to_string()],
            "2026-12-06T12:00:00Z",
            ws_rev,
        );
        let lint = lint_adr_markdown(&rendered, "docs/adr/ADR-PAY-009.md");
        assert!(lint.ok && lint.findings.is_empty(), "lint findings: {:?}", lint.findings);

        // 3. Tampered `policy.lock.json` (drifted constitution) MUST fail closed (`EXIT 78`).
        fs::write(
            ws.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\nproject_id: \"tampered\"\nidentity:\n  profile: \"x\"\n  primary_language: \"en\"\n",
        )
        .expect("tamper constitution");
        let err = resolve_workspace_spec_reversibility(
            &ws.join("docs/adr"),
            &ws.join("specs/payment.md"),
            "Payment Auth SQL Boundary",
            &reqs,
        )
        .expect_err("tampered policy.lock.json must fail closed");
        assert_eq!(err.0, CanonicalExitCode::PolicyTamperDetected);
        assert!(err.1.contains("POLICY_TAMPER_DETECTED"), "{}", err.1);

        let _ = fs::remove_dir_all(&base);
    }
}
