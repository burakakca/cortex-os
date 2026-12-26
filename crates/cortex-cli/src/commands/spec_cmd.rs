//! `cortex spec-to-adr` (EARS Markdown -> `PROVISIONAL` ADR) and
//! `cortex devcontainer init` (`.devcontainer/devcontainer.json` + `Dockerfile.scip`)
//! CLI command implementations (`P1-DEVFLOW`).

#![forbid(unsafe_code)]

use super::common::validate_safe_cli_output_path;
use crate::cli::SpecToAdrArgs;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::monotonic_iso8601_utc;
use cortex_core::ears_spec::{
    EarsRequirement, infer_ears_reversibility_from_constitution, parse_ears_spec_markdown,
    render_provisional_adr_from_ears_with_options,
};
#[cfg(test)]
use cortex_core::ears_spec::render_provisional_adr_from_ears_with_reversibility;
use cortex_core::exocortex::Constitution;
use cortex_core::fs_safe::{
    create_dir_mode_nofollow, read_to_string_nofollow, write_atomic_nofollow_mode,
    write_new_nofollow_mode,
};
use cortex_core::path_globs::extract_path_globs_from_text;
use cortex_core::policy_ratchet::{
    POLICY_LOCK_FILENAME, check_required_axioms, verify_policy_lock_nofollow,
};
use cortex_core::schema::{Reversibility, Sensitivity};
use cortex_core::{
    AdrScanError, current_utc_yyyymmdd_and_iso_date, generate_collision_safe_adr_uid_with,
    is_valid_adr_uid, scan_workspace_adr_uids_nofollow,
};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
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

fn write_new_adr_nofollow(path: &Path, content: &str) -> io::Result<()> {
    write_new_nofollow_mode(path, content.as_bytes(), 0o644, 0o755)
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
        create_dir_mode_nofollow(dir, 0o755).map_err(|e| {
            let code = if e.kind() == io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(libc::ELOOP)
            {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            (
                code,
                format!("failed creating output directory `{}`: {e}", dir.display()),
            )
        })?;
    }
    Ok(())
}

fn resolve_spec_adr_uid(
    out_dir: &Path,
    spec_path: &Path,
    explicit_uid: Option<String>,
) -> Result<String, (CanonicalExitCode, String)> {
    if let Some(raw) = explicit_uid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !is_valid_adr_uid(raw) {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!(
                    "invalid ADR UID `{raw}` (expected `^[A-Z][A-Z0-9_-]{{1,63}}$`)"
                ),
            ));
        }
        return Ok(raw.to_string());
    }

    let mut occupied: HashSet<String> = HashSet::new();
    if let Some(ws_root) = find_workspace_root_for_spec(out_dir, spec_path) {
        match scan_workspace_adr_uids_nofollow(&ws_root) {
            Ok(set) => occupied.extend(set),
            Err(AdrScanError::Tamper(msg)) => {
                return Err((CanonicalExitCode::PolicyTamperDetected, msg));
            }
            Err(AdrScanError::LimitOrIo(msg)) => {
                return Err((CanonicalExitCode::ShallowRepoOrUsage, msg));
            }
        }
    }
    let (yyyymmdd, _) = current_utc_yyyymmdd_and_iso_date();
    generate_collision_safe_adr_uid_with(&yyyymmdd, |cand| {
        let up = cand.to_ascii_uppercase();
        let target = out_dir.join(format!("{cand}.md"));
        Ok(occupied.contains(&up) || fs::symlink_metadata(&target).is_ok())
    })
    .map_err(|msg| (CanonicalExitCode::ShallowRepoOrUsage, msg))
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

/// Dispatch `cortex spec to-adr` from parsed Clap arguments.
pub fn run_spec_to_adr_cli(args: SpecToAdrArgs) -> ExitCode {
    run_spec_to_adr_cli_with_sensitivity(
        args.spec,
        args.uid,
        args.out_dir,
        args.path_globs,
        args.sensitivity.into(),
        args.json,
    )
}

/// Parse an EARS Markdown specification via `O_NOFOLLOW` (`<= 1 MiB`) and emit a `PROVISIONAL`
/// ADR Markdown file at `out_dir/<uid>.md` with fail-closed `sensitivity: local_only`.
pub fn run_spec_to_adr_cli_impl(
    spec_path: PathBuf,
    uid: Option<String>,
    out_dir: PathBuf,
    path_globs: Vec<String>,
    emit_json: bool,
) -> ExitCode {
    run_spec_to_adr_cli_with_sensitivity(
        spec_path,
        uid,
        out_dir,
        path_globs,
        Sensitivity::LocalOnly,
        emit_json,
    )
}

fn emit_spec_err(emit_json: bool, code: CanonicalExitCode, err_id: &str, msg: &str, handoff: bool) -> ExitCode {
    crate::fmt::emit_cli_error(emit_json, code, Some(err_id), msg, handoff)
}

/// Parse an EARS Markdown specification via `O_NOFOLLOW` (`<= 1 MiB`) and create a brand-new
/// `PROVISIONAL` ADR file exclusively (`create_new | O_NOFOLLOW`) at `out_dir/<uid>.md`.
pub fn run_spec_to_adr_cli_with_sensitivity(
    spec_path: PathBuf,
    uid: Option<String>,
    out_dir: PathBuf,
    path_globs: Vec<String>,
    sensitivity: Sensitivity,
    emit_json: bool,
) -> ExitCode {
    if let Err(msg) = ensure_human_non_subagent_process("cortex spec to-adr") {
        return emit_spec_err(emit_json, CanonicalExitCode::PolicyTamperDetected, "POLICY_TAMPER_DETECTED", &msg, true);
    }
    run_spec_to_adr_verified(spec_path, uid, out_dir, path_globs, sensitivity, emit_json)
}

fn run_spec_to_adr_verified(
    spec_path: PathBuf,
    uid: Option<String>,
    out_dir: PathBuf,
    path_globs: Vec<String>,
    sensitivity: Sensitivity,
    emit_json: bool,
) -> ExitCode {
    if is_protected_target_path(&out_dir) {
        let msg = format!("POLICY_TAMPER_DETECTED: refusing protected output directory `{}`", out_dir.display());
        return emit_spec_err(emit_json, CanonicalExitCode::PolicyTamperDetected, "POLICY_TAMPER_DETECTED", &msg, false);
    }
    let resolved_uid = match resolve_spec_adr_uid(&out_dir, &spec_path, uid) {
        Ok(u) => u,
        Err((code, msg)) => {
            let err_id = if code == CanonicalExitCode::PolicyTamperDetected { "POLICY_TAMPER_DETECTED" } else { "CLI_USAGE_ERROR" };
            return emit_spec_err(emit_json, code, err_id, &format!("cortex spec-to-adr: {msg}"), false);
        }
    };
    let out_file = out_dir.join(format!("{resolved_uid}.md"));
    if is_protected_target_path(&out_file) {
        let msg = format!("POLICY_TAMPER_DETECTED: refusing protected output file `{}`", out_file.display());
        return emit_spec_err(emit_json, CanonicalExitCode::PolicyTamperDetected, "POLICY_TAMPER_DETECTED", &msg, false);
    }
    let raw_spec = match read_regular_nofollow_capped(&spec_path, MAX_SPEC_MARKDOWN_BYTES) {
        Ok(s) => s,
        Err(e) => {
            let is_symlink = e.raw_os_error() == Some(libc::ELOOP);
            let (code, err_id, msg) = if is_symlink {
                (CanonicalExitCode::PolicyTamperDetected, "POLICY_TAMPER_DETECTED", format!("POLICY_TAMPER_DETECTED: symlink rejected on spec path `{}`: {e}", spec_path.display()))
            } else {
                (CanonicalExitCode::ShallowRepoOrUsage, "CLI_USAGE_ERROR", format!("cortex spec-to-adr failed reading `{}`: {e}", spec_path.display()))
            };
            return emit_spec_err(emit_json, code, err_id, &msg, false);
        }
    };
    let reqs = parse_ears_spec_markdown(&raw_spec);
    if reqs.is_empty() {
        let msg = format!("cortex spec-to-adr: 0 EARS requirements found in `{}`", spec_path.display());
        return emit_spec_err(emit_json, CanonicalExitCode::ShallowRepoOrUsage, "CLI_USAGE_ERROR", &msg, false);
    }
    let spec_title = derive_spec_title(&raw_spec, &resolved_uid);
    let reversibility = match resolve_workspace_spec_reversibility(&out_dir, &spec_path, &spec_title, &reqs) {
        Ok(rev) => rev,
        Err((code, msg)) => {
            let err_id = if code == CanonicalExitCode::PolicyTamperDetected { "POLICY_TAMPER_DETECTED" } else { "CLI_USAGE_ERROR" };
            return emit_spec_err(emit_json, code, err_id, &format!("cortex spec-to-adr: {msg}"), false);
        }
    };
    if let Err((code, msg)) = ensure_safe_output_dir(&out_dir) {
        let err_id = if code == CanonicalExitCode::PolicyTamperDetected { "POLICY_TAMPER_DETECTED" } else { "CLI_USAGE_ERROR" };
        return emit_spec_err(emit_json, code, err_id, &format!("cortex spec-to-adr: {msg}"), false);
    }
    let mut merged_globs = extract_path_globs_from_text(&raw_spec);
    for g in path_globs {
        let clean = g.trim().to_string();
        if !clean.is_empty() && !merged_globs.contains(&clean) {
            merged_globs.push(clean);
        }
    }
    let now_iso = monotonic_iso8601_utc();
    let adr_markdown = render_provisional_adr_from_ears_with_options(
        &spec_title, &reqs, &resolved_uid, &merged_globs, &now_iso, reversibility, sensitivity,
    );
    if let Err(e) = write_new_adr_nofollow(&out_file, &adr_markdown) {
        let tamper = e.raw_os_error() == Some(libc::ELOOP) || e.kind() == io::ErrorKind::PermissionDenied;
        let code = if tamper { CanonicalExitCode::PolicyTamperDetected } else { CanonicalExitCode::ShallowRepoOrUsage };
        let err_id = if tamper { "POLICY_TAMPER_DETECTED" } else if e.kind() == io::ErrorKind::AlreadyExists { "ADR_FILE_EXISTS" } else { "CLI_USAGE_ERROR" };
        return emit_spec_err(emit_json, code, err_id, &format!("cortex spec-to-adr failed writing `{}`: {e}", out_file.display()), false);
    }
    if emit_json {
        crate::fmt::print_json(&json!({
            "uid": resolved_uid,
            "title": spec_title,
            "epistemic_status": "PROVISIONAL",
            "reversibility": reversibility.as_str(),
            "sensitivity": sensitivity.as_str(),
            "requirements_count": reqs.len(),
            "path_globs": merged_globs,
            "output_path": out_file.display().to_string(),
        }));
    } else {
        println!(
            "cortex spec-to-adr: wrote PROVISIONAL ADR `{}` ({} EARS requirement(s)) to {}",
            resolved_uid, reqs.len(), out_file.display()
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

    #[test]
    fn spec_to_adr_verified_enforces_collision_safe_uid_local_only_default_and_non_overwrite() {
        let base = std::env::temp_dir().join(format!("cx-spec-safe-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let out_dir = ws.join("docs/adr");
        fs::create_dir_all(&out_dir).unwrap();
        let spec = ws.join("billing.md");
        fs::write(&spec, "# Billing Spec\n\n- THE billing-svc SHALL reject unsigned webhooks.\n")
            .unwrap();

        // 1. Omitted `--uid` -> `ADR-YYYYMMDD-<6HEX>`, default `local_only`, single YAML-quoted `path_globs`.
        assert_eq!(
            run_spec_to_adr_verified(
                spec.clone(),
                None,
                out_dir.clone(),
                vec!["crates/billing/**".to_string()],
                Sensitivity::LocalOnly,
                true,
            ),
            ExitCode::from(EXIT_OK)
        );
        let generated = fs::read_dir(&out_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("md"))
            .expect("generated ADR file");
        let stem = generated.file_stem().unwrap().to_str().unwrap();
        assert!(stem.starts_with("ADR-20") && stem.len() == 19 && is_valid_adr_uid(stem), "stem={stem}");
        let raw = fs::read_to_string(&generated).unwrap();
        assert!(raw.contains("sensitivity: local_only"));
        assert_eq!(raw.matches("path_globs:").count(), 1);
        assert!(raw.contains("path_globs: [\"crates/billing/**\"]"));
        let lint = lint_adr_markdown(&raw, "docs/adr/gen.md");
        assert!(lint.ok && lint.findings.is_empty(), "{:?}", lint.findings);

        // 2. Existing sealed ADR MUST NOT be overwritten (`EXIT 64`, bytes stay identical).
        let sealed_path = out_dir.join("ADR-SEALED-001.md");
        let sealed_orig = "---\nuid: ADR-SEALED-001\nepistemic_status: HUMAN_VERIFIED\n---\n\nSEALED CONTENT\n";
        fs::write(&sealed_path, sealed_orig).unwrap();
        assert_eq!(
            run_spec_to_adr_verified(
                spec.clone(),
                Some("ADR-SEALED-001".to_string()),
                out_dir.clone(),
                Vec::new(),
                Sensitivity::Shareable,
                false,
            ),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        assert_eq!(fs::read_to_string(&sealed_path).unwrap(), sealed_orig);

        // 3. Invalid explicit `--uid` rejected with `EXIT 64`.
        assert_eq!(
            run_spec_to_adr_verified(
                spec,
                Some("bad_lower\nuid: HACK".to_string()),
                out_dir,
                Vec::new(),
                Sensitivity::LocalOnly,
                false,
            ),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );

        let _ = fs::remove_dir_all(&base);
    }
}
