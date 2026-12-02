//! `DOC-10` (Workspace Template Version & Drift) and `DOC-11` (`PATH` Binary Shadowing)
//! strictly read-only, zero-model preflight checks (`ADR-0001`).

#![forbid(unsafe_code)]

use crate::doctor::{DoctorCheckResult, DoctorOptions};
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

const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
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
            let same_version_updates = match same_version_res {
                Ok(updates) => updates,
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
                Err(_) => Vec::new(),
            };
            if !same_version_updates.is_empty() {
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
            } else {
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

/// Probe `<binary> --version` with a strict bounded timeout (`2s`).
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

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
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
                return trimmed;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return format!("timeout(>{}s)", timeout.as_secs());
                }
                std::thread::sleep(Duration::from_millis(20));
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
    let owned_env = if path_env_override.is_none() {
        std::env::var_os("PATH")
    } else {
        None
    };
    let path_os_opt = path_env_override.or(owned_env.as_deref());

    let mut seen_canonical: HashSet<PathBuf> = HashSet::new();
    let mut distinct: Vec<PathBinaryEntry> = Vec::new();

    if let Some(path_os) = path_os_opt {
        for dir in std::env::split_paths(path_os) {
            if dir.as_os_str().is_empty() || distinct.len() >= MAX_DISTINCT_PATH_BINARIES {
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
            if !seen_canonical.insert(canonical_path.clone()) {
                continue;
            }
            let version_output = probe_binary_version_bounded(&canonical_path, VERSION_PROBE_TIMEOUT);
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
                    "Remove stale `cortex` copies from PATH so only one canonical binary remains, or pin explicitly with `cortex bootstrap --pin-bin {primary}`"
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

pub(crate) fn run_doc10_and_doc11(
    opts: &DoctorOptions,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> (Doc10Result, Doc11Result) {
    let doc10 = run_doc10_template_drift_check_with_cortex_home(
        &opts.workspace,
        Some(&opts.cortex_home),
        None,
        first_failure,
    );
    let doc11 = run_doc11_path_shadowing_check(None);
    (doc10, doc11)
}
