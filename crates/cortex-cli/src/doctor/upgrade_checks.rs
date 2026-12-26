//! `DOC-10` (Workspace Template Version & Drift) and `DOC-11` (`PATH` Binary Shadowing)
//! strictly read-only, zero-model preflight checks (`ADR-0001`).

#![forbid(unsafe_code)]

use crate::doctor::DoctorCheckResult;
use crate::exit_codes::CanonicalExitCode;
use crate::upgrade::{
    PendingProvisionalAdr, SemverDelta, UpgradeClass, UpgradeError, UpgradeOptions,
    WorkspaceDriftStatus, plan_upgrade, scan_pending_provisional_adrs_nofollow,
    summarize_workspace_drift_with_cortex_home,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DISTINCT_PATH_BINARIES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathBinaryEntry {
    pub path: PathBuf,
    pub canonical_path: PathBuf,
    pub version_output: String,
}

#[derive(Debug, Clone)]
pub struct Doc10Result {
    pub summary_label: String,
    pub pending_provisional_adrs: Vec<PendingProvisionalAdr>,
    pub check: DoctorCheckResult,
}

#[derive(Debug, Clone)]
pub struct Doc11Result {
    pub summary_label: String,
    pub binaries: Vec<PathBinaryEntry>,
    pub check: DoctorCheckResult,
}

/// Evaluate `DOC-10` (Workspace Template Version & Drift) strictly read-only (`0` writes, `0` heavy init).
///
/// - `ok` when up-to-date or non-Cortex workspace.
/// - `warn` (exit code stays `0`) on major/minor/patch delta, hash drift, N-1 downgrade, or legacy
///   unmanaged workspace lacking `.cortex/managed.lock.json`.
/// - `failed` (`EXIT 78`) ONLY when `.cortex/managed.lock.json` is symlinked/tampered/malformed or
///   `$CORTEX_HOME/upgrades/<ws>/backups` / legacy `.cortex/backups` fails `0700`/non-symlink checks.
pub fn run_doc10_template_drift_check(
    workspace: &Path,
    binary_version_override: Option<&str>,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> Doc10Result {
    run_doc10_template_drift_check_with_cortex_home(
        workspace,
        None,
        binary_version_override,
        first_failure,
    )
}

fn detect_same_version_pending_template_updates(
    workspace: &Path,
    cortex_home: Option<&Path>,
) -> Result<Vec<String>, UpgradeError> {
    let mut opts = UpgradeOptions::new(
        workspace.to_path_buf(),
        cortex_home.map(Path::to_path_buf).unwrap_or_else(|| {
            std::env::temp_dir().join("cortex-os-nonexistent-home-sentinel")
        }),
    );
    opts.skip_db = true;
    plan_upgrade(&opts).map(|plan| {
        plan.entries
            .into_iter()
            .filter(|e| {
                matches!(
                    e.classification,
                    UpgradeClass::SafeTemplateUpdate | UpgradeClass::ConflictNeedsMerge
                )
            })
            .map(|e| e.path)
            .collect()
    })
}

/// Evaluate `DOC-10` with an explicit optional `cortex_home` so out-of-tree
/// `$CORTEX_HOME/upgrades/<ws>/backups` permissions and non-symlink invariants are verified too.
pub fn run_doc10_template_drift_check_with_cortex_home(
    workspace: &Path,
    cortex_home: Option<&Path>,
    binary_version_override: Option<&str>,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> Doc10Result {
    let pending_provisional_adrs = scan_pending_provisional_adrs_nofollow(workspace);
    let mut res = match summarize_workspace_drift_with_cortex_home(
        workspace,
        cortex_home,
        binary_version_override,
    ) {
        WorkspaceDriftStatus::UpToDate {
            version,
            managed_count,
            customized_files,
        } => {
            let same_version_res = if version == crate::CORTEX_CLI_VERSION {
                detect_same_version_pending_template_updates(workspace, cortex_home)
            } else {
                Ok(Vec::new())
            };
            match same_version_res {
                Err(UpgradeError::PolicyTamper(detail)) => {
                    if first_failure
                        .as_ref()
                        .is_none_or(|(c, _)| *c != CanonicalExitCode::PolicyTamperDetected)
                    {
                        *first_failure =
                            Some((CanonicalExitCode::PolicyTamperDetected, detail.clone()));
                    }
                    return Doc10Result {
                        summary_label: "failed".to_string(),
                        pending_provisional_adrs,
                        check: DoctorCheckResult {
                            id: "DOC-10".to_string(),
                            title: "Workspace Template Version & Drift".to_string(),
                            status: "failed".to_string(),
                            detail,
                            remediation: Some(
                                "Resolve tampered workspace/out-of-tree upgrade configuration or restore a valid `.cortex/managed.lock.json`"
                                    .to_string(),
                            ),
                        },
                    };
                }
                Err(err) => {
                    let detail = err.to_string();
                    if crate::doctor::is_os_sandbox_eperm_msg(&detail) {
                        let msg = format!("SANDBOX_EPERM: {detail}");
                        if first_failure.is_none() {
                            *first_failure =
                                Some((CanonicalExitCode::SandboxUnavailable, msg.clone()));
                        }
                        Doc10Result {
                            summary_label: "sandbox_restricted".to_string(),
                            pending_provisional_adrs: Vec::new(),
                            check: DoctorCheckResult {
                                id: "DOC-10".to_string(),
                                title: "Workspace Template Version & Drift".to_string(),
                                status: "sandbox_restricted".to_string(),
                                detail: msg,
                                remediation: Some(
                                    crate::doctor::SANDBOX_EPERM_REMEDIATION.to_string(),
                                ),
                            },
                        }
                    } else {
                        Doc10Result {
                            summary_label: "warn_probe_error".to_string(),
                            pending_provisional_adrs: Vec::new(),
                            check: DoctorCheckResult {
                                id: "DOC-10".to_string(),
                                title: "Workspace Template Version & Drift".to_string(),
                                status: "warn".to_string(),
                                detail: format!(
                                    "same-version template update inspection failed ({version}, managed_files={managed_count}): {detail}"
                                ),
                                remediation: Some(
                                    "Inspect workspace files/permissions and run `cortex upgrade --dry-run` from a human terminal"
                                        .to_string(),
                                ),
                            },
                        }
                    }
                }
                Ok(same_version_updates) if !same_version_updates.is_empty() => {
                    let preview: Vec<&str> = same_version_updates
                        .iter()
                        .take(6)
                        .map(String::as_str)
                        .collect();
                    Doc10Result {
                        summary_label: "warn_template_updates".to_string(),
                        pending_provisional_adrs: Vec::new(),
                        check: DoctorCheckResult {
                            id: "DOC-10".to_string(),
                            title: "Workspace Template Version & Drift".to_string(),
                            status: "warn".to_string(),
                            detail: format!(
                                "same-version template updates available ({version}, safe_template_updates={}, managed_files={managed_count}) [{}]",
                                same_version_updates.len(),
                                preview.join(", ")
                            ),
                            remediation: Some(
                                "Run `cortex upgrade --dry-run && cortex upgrade` from an interactive human terminal to apply updated binary templates"
                                    .to_string(),
                            ),
                        },
                    }
                }
                Ok(_) => {
                    let custom_suffix = if customized_files.is_empty() {
                        String::new()
                    } else {
                        let preview: Vec<&str> = customized_files
                            .iter()
                            .take(6)
                            .map(String::as_str)
                            .collect();
                        format!(
                            ", customized_files={} [{}]",
                            customized_files.len(),
                            preview.join(", ")
                        )
                    };
                    Doc10Result {
                        summary_label: "ok".to_string(),
                        pending_provisional_adrs: Vec::new(),
                        check: DoctorCheckResult {
                            id: "DOC-10".to_string(),
                            title: "Workspace Template Version & Drift".to_string(),
                            status: "ok".to_string(),
                            detail: format!(
                                "managed.lock.json up to date (version={version}, managed_files={managed_count}, drift=0{custom_suffix})"
                            ),
                            remediation: None,
                        },
                    }
                }
            }
        }
        WorkspaceDriftStatus::NotCortexWorkspace => Doc10Result {
            summary_label: "ok".to_string(),
            pending_provisional_adrs: Vec::new(),
            check: DoctorCheckResult {
                id: "DOC-10".to_string(),
                title: "Workspace Template Version & Drift".to_string(),
                status: "ok".to_string(),
                detail: "no Cortex-managed templates detected in workspace".to_string(),
                remediation: None,
            },
        },
        WorkspaceDriftStatus::LegacyUnmanaged {
            binary_version,
            remediation,
        } => Doc10Result {
            summary_label: "warn_unmanaged".to_string(),
            pending_provisional_adrs: Vec::new(),
            check: DoctorCheckResult {
                id: "DOC-10".to_string(),
                title: "Workspace Template Version & Drift".to_string(),
                status: "warn".to_string(),
                detail: format!(
                    "legacy Cortex workspace lacks `.cortex/managed.lock.json` (binary={binary_version})"
                ),
                remediation: Some(remediation),
            },
        },
        WorkspaceDriftStatus::Drifted {
            from_version,
            to_version,
            semver_delta,
            drifted_files,
            remediation,
        } => {
            let label = match semver_delta {
                SemverDelta::Downgrade => "warn_binary_older",
                _ => "warn_drifted",
            };
            let detail = if drifted_files.is_empty() {
                format!(
                    "template version delta={} ({from_version} -> {to_version}); drifted_files=0",
                    semver_delta.as_str()
                )
            } else {
                let preview: Vec<&str> = drifted_files.iter().take(6).map(String::as_str).collect();
                format!(
                    "template version delta={} ({from_version} -> {to_version}); drifted_files={} [{}]",
                    semver_delta.as_str(),
                    drifted_files.len(),
                    preview.join(", ")
                )
            };
            Doc10Result {
                summary_label: label.to_string(),
                pending_provisional_adrs: Vec::new(),
                check: DoctorCheckResult {
                    id: "DOC-10".to_string(),
                    title: "Workspace Template Version & Drift".to_string(),
                    status: "warn".to_string(),
                    detail,
                    remediation: Some(remediation),
                },
            }
        }
        WorkspaceDriftStatus::TamperedOrMalformed { detail } => {
            if crate::doctor::is_os_sandbox_eperm_msg(&detail) {
                let msg = format!("SANDBOX_EPERM: {detail}");
                if first_failure.is_none() {
                    *first_failure = Some((CanonicalExitCode::SandboxUnavailable, msg.clone()));
                }
                Doc10Result {
                    summary_label: "sandbox_restricted".to_string(),
                    pending_provisional_adrs: Vec::new(),
                    check: DoctorCheckResult {
                        id: "DOC-10".to_string(),
                        title: "Workspace Template Version & Drift".to_string(),
                        status: "sandbox_restricted".to_string(),
                        detail: msg,
                        remediation: Some(crate::doctor::SANDBOX_EPERM_REMEDIATION.to_string()),
                    },
                }
            } else {
                if first_failure
                    .as_ref()
                    .is_none_or(|(c, _)| *c != CanonicalExitCode::PolicyTamperDetected)
                {
                    *first_failure = Some((CanonicalExitCode::PolicyTamperDetected, detail.clone()));
                }
                Doc10Result {
                    summary_label: "failed".to_string(),
                    pending_provisional_adrs: Vec::new(),
                    check: DoctorCheckResult {
                        id: "DOC-10".to_string(),
                        title: "Workspace Template Version & Drift".to_string(),
                        status: "failed".to_string(),
                        detail,
                        remediation: Some(
                            "Restore a valid, non-symlink `.cortex/managed.lock.json` (or run `cortex upgrade --adopt` from a human terminal)"
                                .to_string(),
                        ),
                    },
                }
            }
        }
    };

    if !pending_provisional_adrs.is_empty() {
        let paths: Vec<&str> = pending_provisional_adrs
            .iter()
            .take(6)
            .map(|a| a.path.as_str())
            .collect();
        res.check.detail.push_str(&format!(
            "; pending_provisional_adrs={} [{}]",
            pending_provisional_adrs.len(),
            paths.join(", ")
        ));
        let first_adr = &pending_provisional_adrs[0];
        let adr_hint = format!(
            "Seal pending PROVISIONAL ADR(s): `git add {} && cortex adr stamp --staged` (and commit afterwards)",
            first_adr.path
        );
        res.check.remediation = match res.check.remediation.take() {
            Some(existing) => Some(format!("{existing}; {adr_hint}")),
            None => Some(adr_hint),
        };
    }
    res.pending_provisional_adrs = pending_provisional_adrs;
    res
}

fn current_binary_version_line() -> String {
    format!(
        "cortex {} (build={}, schema={}, profile={})",
        crate::CORTEX_CLI_VERSION,
        crate::CORTEX_BUILD_VERSION,
        cortex_core::CORTEX_SCHEMA_VERSION,
        crate::runtime_init::active_quant_profile_id()
    )
}

fn format_version_probe_timeout(timeout: Duration) -> String {
    if timeout.subsec_millis() == 0 && timeout.as_secs() > 0 {
        format!("timeout(>{}s)", timeout.as_secs())
    } else {
        format!("timeout(>{}ms)", timeout.as_millis())
    }
}

/// Probe `<binary> --version` with a strict bounded timeout.
fn probe_binary_version_bounded(binary: &Path, timeout: Duration) -> String {
    let Ok(mut child) = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return "spawn_error".to_string();
    };

    let start = Instant::now();
    let deadline = start + timeout;
    let format_finished = |child: &mut std::process::Child, status: std::process::ExitStatus| {
        let mut out = String::new();
        if let Some(stdout) = child.stdout.take() {
            let _ = stdout.take(512).read_to_string(&mut out);
        }
        let trimmed = out.lines().next().unwrap_or("").trim().to_string();
        if status.success() && !trimmed.is_empty() {
            return trimmed;
        }
        if trimmed.is_empty() {
            return format!("exit({})", status.code().unwrap_or(-1));
        }
        trimmed
    };

    loop {
        match child.try_wait() {
            Ok(Some(status)) => return format_finished(&mut child, status),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    if let Ok(Some(status)) = child.try_wait() {
                        return format_finished(&mut child, status);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return format_version_probe_timeout(timeout);
                }
                let step = if now.saturating_duration_since(start) < Duration::from_millis(100) {
                    Duration::from_millis(5)
                } else {
                    Duration::from_millis(20)
                };
                std::thread::sleep(step.min(deadline.saturating_duration_since(now)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return "wait_error".to_string();
            }
        }
    }
}

/// Scan `path_env` (defaults to `std::env::var_os("PATH")`) for all executable `cortex` binaries,
/// canonicalizing & deduplicating strictly by canonical path so duplicate `PATH` entries or
/// symlinks pointing to the same binary produce `status: "ok"`.
pub fn run_doc11_path_shadowing_check(path_env_override: Option<&OsStr>) -> Doc11Result {
    run_doc11_path_shadowing_check_with_timeout(path_env_override, VERSION_PROBE_TIMEOUT)
}

/// Scan `path_env` with an explicit per-binary `--version` probe timeout and an in-process
/// fast path when a `PATH` candidate resolves to the currently running binary.
pub fn run_doc11_path_shadowing_check_with_timeout(
    path_env_override: Option<&OsStr>,
    timeout: Duration,
) -> Doc11Result {
    let owned_env = if path_env_override.is_none() {
        std::env::var_os("PATH")
    } else {
        None
    };
    let path_os_opt = path_env_override.or(owned_env.as_deref());
    let self_canon = std::env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)));

    let mut seen_canonical: HashSet<PathBuf> = HashSet::new();
    let mut distinct: Vec<PathBinaryEntry> = Vec::new();

    let mise_data = std::env::var_os("MISE_DATA_DIR").map(PathBuf::from);
    let mise_shims_roots =
        crate::doctor::env_checks::collect_mise_shims_roots(mise_data.as_deref());

    if let Some(path_os) = path_os_opt {
        for dir in std::env::split_paths(path_os) {
            if dir.as_os_str().is_empty()
                || distinct.len() >= MAX_DISTINCT_PATH_BINARIES
                || crate::doctor::env_checks::is_mise_shims_dir(&dir, &mise_shims_roots)
            {
                continue;
            }
            let candidate = dir.join("cortex");
            let Ok(meta) = fs::metadata(&candidate) else {
                continue;
            };
            if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
                continue;
            }
            let canonical_path = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            if canonical_path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("mise"))
            {
                continue;
            }
            if !seen_canonical.insert(canonical_path.clone()) {
                continue;
            }
            let version_output = if self_canon.as_deref() == Some(canonical_path.as_path()) {
                current_binary_version_line()
            } else {
                probe_binary_version_bounded(&canonical_path, timeout)
            };
            distinct.push(PathBinaryEntry {
                path: candidate,
                canonical_path,
                version_output,
            });
        }
    }

    if distinct.len() >= 2 {
        let summary_parts: Vec<String> = distinct
            .iter()
            .map(|b| format!("{} [{}]", b.canonical_path.display(), b.version_output))
            .collect();
        let primary = distinct[0].canonical_path.display();
        Doc11Result {
            summary_label: "warn_shadowing".to_string(),
            check: DoctorCheckResult {
                id: "DOC-11".to_string(),
                title: "PATH Binary Shadowing".to_string(),
                status: "warn".to_string(),
                detail: format!(
                    "{} distinct `cortex` binaries found on PATH: {}",
                    distinct.len(),
                    summary_parts.join("; ")
                ),
                remediation: Some(format!(
                    "Remove stale `cortex` copies from PATH so only one canonical binary remains, or pin explicitly via `/dev/tty` `cortex init --target <harness> --pin-bin \"{primary}\"` (harness: antigravity|claude|cursor|opencode|pi|all)"
                )),
            },
            binaries: distinct,
        }
    } else if let Some(single) = distinct.first() {
        Doc11Result {
            summary_label: "ok".to_string(),
            check: DoctorCheckResult {
                id: "DOC-11".to_string(),
                title: "PATH Binary Shadowing".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "single canonical `cortex` binary on PATH: {} [{}]",
                    single.canonical_path.display(),
                    single.version_output
                ),
                remediation: None,
            },
            binaries: distinct,
        }
    } else {
        Doc11Result {
            summary_label: "ok".to_string(),
            check: DoctorCheckResult {
                id: "DOC-11".to_string(),
                title: "PATH Binary Shadowing".to_string(),
                status: "ok".to_string(),
                detail: "no duplicate `cortex` binaries on PATH (0 found)".to_string(),
                remediation: None,
            },
            binaries: distinct,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harnesses::skills_templates::render_root_agents_md;
    use crate::harnesses::BootstrapOptions;
    use crate::upgrade::manifest::{ManagedEntry, ManagedLockManifest, ManagedMode};
    use crate::upgrade::write_manifest_nofollow;
    use crate::xml_envelope::generate_csprng_nonce_128;
    use cortex_core::sha256_hex;

    #[test]
    fn df31428_doc10_surfaces_same_version_non_tamper_probe_error_as_warn() {
        let nonce = generate_csprng_nonce_128().expect("nonce");
        let ws = std::env::temp_dir().join(format!("cx-doc10-probe-err-{}", &nonce[..12]));
        let cortex_home = ws.join("cortex_home");
        fs::create_dir_all(&cortex_home).expect("mkdir home");
        fs::create_dir_all(ws.join(".claude")).expect("mkdir .claude");

        // Up-to-date managed AGENTS.md so summarize_workspace_drift returns UpToDate at current version.
        let agents_md = render_root_agents_md(&BootstrapOptions::default());
        fs::write(ws.join("AGENTS.md"), &agents_md).expect("write AGENTS.md");
        let mut manifest = ManagedLockManifest::new(crate::CORTEX_CLI_VERSION);
        manifest.entries.insert(
            "AGENTS.md".to_string(),
            ManagedEntry {
                managed_version: crate::CORTEX_CLI_VERSION.to_string(),
                template_hash: sha256_hex(agents_md.as_bytes()),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
        write_manifest_nofollow(&ws, &manifest).expect("write manifest");

        // Oversized untracked `.claude/CLAUDE.md` (> 8 MiB MAX_MANAGED_READ_BYTES) triggers a
        // non-tamper UsageOrIo error inside `plan_upgrade` during same-version inspection.
        let oversized = fs::File::create(ws.join(".claude/CLAUDE.md")).expect("create oversized CLAUDE.md");
        oversized.set_len(8 * 1024 * 1024 + 64).expect("set_len oversized CLAUDE.md");

        let mut first_failure = None;
        let res = run_doc10_template_drift_check_with_cortex_home(
            &ws,
            Some(&cortex_home),
            None,
            &mut first_failure,
        );
        assert_eq!(res.check.status, "warn", "unexpected DOC-10 check: {:?}", res.check);
        assert_eq!(res.summary_label, "warn_probe_error");
        assert!(
            res.check.detail.contains(".claude/CLAUDE.md"),
            "detail should surface underlying error: {}",
            res.check.detail
        );
        assert!(first_failure.is_none(), "warn_probe_error must not escalate to hard failure");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn doc11_self_binary_fast_path_and_bounded_timeout_formatting() {
        assert_eq!(VERSION_PROBE_TIMEOUT, Duration::from_secs(5));
        assert_eq!(format_version_probe_timeout(Duration::from_secs(5)), "timeout(>5s)");
        assert_eq!(format_version_probe_timeout(Duration::from_secs(1)), "timeout(>1s)");
        assert_eq!(
            format_version_probe_timeout(Duration::from_millis(500)),
            "timeout(>500ms)"
        );
        assert_eq!(
            format_version_probe_timeout(Duration::from_millis(1500)),
            "timeout(>1500ms)"
        );
        assert_eq!(
            format_version_probe_timeout(Duration::from_millis(0)),
            "timeout(>0ms)"
        );

        let nonce = generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-doc11-fastpath-{}", &nonce[..12]));
        let bin_self = root.join("bin_self");
        let bin_slow = root.join("bin_slow");
        fs::create_dir_all(&bin_self).expect("mkdir bin_self");
        fs::create_dir_all(&bin_slow).expect("mkdir bin_slow");

        // Symlink `cortex` to the currently running executable: must hit the in-process fast path
        // without fork+exec (if it executed the test binary with `--version`, it would fail!).
        let current_exe = std::env::current_exe().expect("current_exe");
        std::os::unix::fs::symlink(&current_exe, bin_self.join("cortex"))
            .expect("symlink self binary");

        let fast_res = run_doc11_path_shadowing_check_with_timeout(
            Some(bin_self.as_os_str()),
            Duration::from_millis(1),
        );
        assert_eq!(fast_res.check.status, "ok");
        assert_eq!(fast_res.binaries.len(), 1);
        assert_eq!(fast_res.binaries[0].version_output, current_binary_version_line());
        assert!(fast_res.binaries[0].version_output.starts_with(&format!(
            "cortex {} (build={}, schema={}, profile=",
            crate::CORTEX_CLI_VERSION,
            crate::CORTEX_BUILD_VERSION,
            cortex_core::CORTEX_SCHEMA_VERSION,
        )));

        // Sub-second bounded timeout on hanging binary (`exec sleep 10` avoids orphan grandchild).
        let slow_bin = bin_slow.join("cortex");
        fs::write(&slow_bin, "#!/bin/sh\nexec sleep 10\n").expect("write slow fake binary");
        fs::set_permissions(&slow_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod slow fake binary");
        let start = Instant::now();
        let slow_res = run_doc11_path_shadowing_check_with_timeout(
            Some(bin_slow.as_os_str()),
            Duration::from_millis(250),
        );
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(slow_res.binaries.len(), 1);
        assert_eq!(slow_res.binaries[0].version_output, "timeout(>250ms)");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn doc11_ignores_mise_shim_proxies_while_catching_real_duplicate_binaries() {
        let nonce = generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-doc11-mise-{}", &nonce[..12]));
        let mise_shims = root.join("share/mise/shims");
        let mise_cellar = root.join("homebrew/bin");
        let cargo_bin = root.join("cargo/bin");
        let extra_bin = root.join("local/bin");
        for d in [&mise_shims, &mise_cellar, &cargo_bin, &extra_bin] {
            fs::create_dir_all(d).expect("mkdir");
        }

        // Fake `mise` binary symlinked into `mise/shims/cortex`.
        let fake_mise = mise_cellar.join("mise");
        fs::write(&fake_mise, "#!/bin/sh\necho '2026.11.8 macos-arm64'\n").unwrap();
        fs::set_permissions(&fake_mise, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&fake_mise, mise_shims.join("cortex")).unwrap();

        // Single real `cortex` binary (symlinked to current_exe for fast in-process probe).
        let current_exe = std::env::current_exe().expect("current_exe");
        std::os::unix::fs::symlink(&current_exe, cargo_bin.join("cortex")).unwrap();

        let path_with_mise =
            std::env::join_paths([&mise_shims, &cargo_bin]).expect("join PATH");
        let res_ok = run_doc11_path_shadowing_check_with_timeout(
            Some(path_with_mise.as_os_str()),
            Duration::from_secs(1),
        );
        assert_eq!(res_ok.check.status, "ok", "mise shim must not trigger DOC-11: {:?}", res_ok.check);
        assert_eq!(res_ok.binaries.len(), 1);

        // Adding a genuine second `cortex` binary must still warn.
        let dup_bin = extra_bin.join("cortex");
        fs::write(&dup_bin, "#!/bin/sh\necho 'cortex 3.21.0'\n").unwrap();
        fs::set_permissions(&dup_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let path_with_dup =
            std::env::join_paths([&mise_shims, &cargo_bin, &extra_bin]).expect("join PATH");
        let res_warn = run_doc11_path_shadowing_check_with_timeout(
            Some(path_with_dup.as_os_str()),
            Duration::from_secs(1),
        );
        assert_eq!(res_warn.check.status, "warn");
        assert_eq!(res_warn.summary_label, "warn_shadowing");
        assert_eq!(res_warn.binaries.len(), 2);

        let _ = fs::remove_dir_all(&root);
    }
}
