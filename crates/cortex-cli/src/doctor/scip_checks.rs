//! Read-only `DOC-05` SCIP cloud-visibility, `?immutable=1` index staleness, and
//! embedded `toolchains.lock.json` placeholder checks (`DF-314-31`).

#![forbid(unsafe_code)]

use crate::commands::common::compute_workspace_namespace_readonly;
use crate::doctor::env_checks::run_cmd_bounded;
use crate::doctor::{DoctorOptions, SANDBOX_EPERM_REMEDIATION, is_os_sandbox_eperm_io};
use crate::exit_codes::CanonicalExitCode;
use crate::model_install::{
    EMBEDDED_TOOLCHAINS_LOCK_JSON, ModelLockfile, current_model_target_triple,
    load_model_lockfile_nofollow, parse_model_lockfile_str,
};
use crate::neural_embed::artifacts::is_valid_pinned_sha256;
use cortex_core::fs_safe::{open_read_nofollow, verify_no_symlink_chain_full};
use cortex_core::policy_ratchet::{egress_strictness_rank_exact, policy_lock_egress_strictly_local};
use cortex_core::{
    Constitution, Sensitivity, effective_repo_scip_ceiling, verify_policy_lock_nofollow,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const GIT_HEAD_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const SQL_SCIP_META_BY_NAMESPACE: &str =
    "SELECT commit_sha, indexed_at FROM scip_meta WHERE namespace = ?1";
const SQL_SCIP_META_LEGACY: &str = "SELECT commit_sha, indexed_at FROM scip_meta LIMIT 1";
const LOCAL_ONLY_OPTIONAL_REMEDIATION: &str = "Optional: SCIP symbols default to `local_only` (hidden under `cloud_llm`); run `cortex init --full-power` in your terminal (or set `scip_sensitivity: shareable` in `_genesis/constitution.yaml`) to enable cloud visibility.";
const LOCAL_ONLY_NO_CONSTITUTION_REMEDIATION: &str = "Optional: SCIP symbols default to `local_only` (hidden under `cloud_llm`); run `cortex init --target <harness> --full-power` in your terminal to create a constitution and enable cloud visibility.";
const LOCAL_ONLY_LOCKED_REMEDIATION: &str = "Optional: SCIP symbols default to `local_only` (hidden under `cloud_llm`); `policy.lock.json` seals `_genesis/constitution.yaml`, so propose `scip_sensitivity: shareable` in a reviewed PR to enable cloud visibility.";
const LOCAL_ONLY_TEAM_REMEDIATION: &str = "Optional: SCIP symbols default to `local_only` (hidden under `cloud_llm`); this repository is team-governed (`_genesis/maintainers.toml`), so propose `scip_sensitivity: shareable` in a reviewed PR to enable cloud visibility.";
const LOCK_FLOOR_INCONSISTENT_REMEDIATION: &str = "`policy.lock.json` records a `strictly_local` (or invalid) `parent_controls_floor.egress_mode` but looser `effective_controls`; regenerate it from the parent policy with `cortex init --write-policy-lock --parent-policy <PATH>` in your terminal.";
const LOCK_EGRESS_INVALID_REMEDIATION: &str = "`policy.lock.json` records a non-canonical or invalid `effective_controls.egress_mode`; regenerate a valid lockfile with `cortex init --write-policy-lock` in your terminal.";

/// Combined read-only outcome of the `DOC-05` SCIP & lockfile advisory checks.
#[derive(Debug, Clone, Default)]
pub(crate) struct Doc05AdvisoryOutcome {
    pub detail_parts: Vec<String>,
    pub warn: bool,
    pub sandbox_restricted: bool,
    pub failure: Option<(CanonicalExitCode, String)>,
    pub remediation: Option<String>,
}

impl Doc05AdvisoryOutcome {
    fn note(&mut self, detail: impl Into<String>) {
        self.detail_parts.push(detail.into());
    }

    fn record_tamper(&mut self, msg: String) {
        self.detail_parts.push(msg.clone());
        self.failure
            .get_or_insert((CanonicalExitCode::PolicyTamperDetected, msg));
    }

    fn record_sandbox_eperm(&mut self, detail: String) {
        self.sandbox_restricted = true;
        self.detail_parts.push(detail);
        self.remediation
            .get_or_insert_with(|| SANDBOX_EPERM_REMEDIATION.to_string());
    }

    fn record_warning(&mut self, detail: String, remediation: Option<&str>) {
        let already_warn = self.warn;
        self.detail_parts.push(detail);
        self.warn = true;
        if (!already_warn || self.remediation.is_none())
            && let Some(hint) = remediation
        {
            self.remediation = Some(hint.to_string());
        }
    }
}

/// Encode a POSIX path into a SQLite `file:...` URI with `?mode=ro&immutable=1` so SQLite
/// never opens or creates `-wal`/`-shm`/`-journal` sidecar files.
pub(crate) fn encode_sqlite_immutable_uri(path: &Path) -> Result<String, String> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err("invalid empty or NUL-containing SQLite path".to_string());
    }
    let leading_slashes = bytes.iter().take_while(|&&byte| byte == b'/').count();
    let mut uri = String::from(if leading_slashes > 0 {
        "file:///"
    } else {
        "file:"
    });
    for &byte in &bytes[leading_slashes..] {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/') {
            uri.push(byte as char);
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

/// Return `<model_id>/<artifact_key>` entries in `lock` containing `REPLACE_WITH_*`
/// placeholders (or unpinned SHA-256 digests) for `target_triple`.
pub(crate) fn find_active_target_lockfile_placeholders(
    lock: &ModelLockfile,
    target_triple: &str,
) -> Vec<String> {
    const TOKENIZER_KEY: &str = "sentencepiece.bpe.model";
    let ort_target_key = format!("libonnxruntime.so:{target_triple}");
    let required_keys: &[&str] = match target_triple {
        "darwin-arm64" | "darwin-x86_64" => &["model.safetensors", TOKENIZER_KEY],
        "linux-gnu-x86_64" | "linux-gnu-arm64" => {
            &["model_qint8.onnx", TOKENIZER_KEY, &ort_target_key]
        }
        "linux-musl-x86_64" | "linux-musl-arm64" => &["model_unfused_qint8.onnx", TOKENIZER_KEY],
        _ => return Vec::new(),
    };
    let has_placeholder = |value: &str| value.to_ascii_uppercase().contains("REPLACE_WITH_");
    let is_unpinned_sha = |digest: &str| has_placeholder(digest) || !is_valid_pinned_sha256(digest);

    let mut unpinned_entries = Vec::new();
    for (model_id, entry) in &lock.models {
        for &candidate_key in required_keys {
            let resolved = entry
                .artifacts
                .get(candidate_key)
                .map(|artifact| (candidate_key, artifact))
                .or_else(|| {
                    (candidate_key == ort_target_key)
                        .then_some("libonnxruntime.so")
                        .and_then(|fallback_key| {
                            entry
                                .artifacts
                                .get(fallback_key)
                                .map(|artifact| (fallback_key, artifact))
                        })
                });
            if let Some((artifact_key, artifact)) = resolved
                && (is_unpinned_sha(&artifact.sha256)
                    || has_placeholder(&artifact.url)
                    || artifact
                        .archive_sha256
                        .as_deref()
                        .is_some_and(is_unpinned_sha))
            {
                unpinned_entries.push(format!("{model_id}/{artifact_key}"));
            }
        }
    }
    unpinned_entries
}

fn is_ascii_hex(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn commit_shas_match(indexed_sha: &str, head_sha: &str) -> bool {
    let indexed = indexed_sha.trim();
    let head = head_sha.trim();
    if !is_ascii_hex(indexed) || !is_ascii_hex(head) {
        return false;
    }
    let shared_len = indexed.len().min(head.len());
    (indexed.len() == head.len() || shared_len >= 7)
        && indexed.as_bytes()[..shared_len].eq_ignore_ascii_case(&head.as_bytes()[..shared_len])
}

fn resolve_git_head_sha_readonly(workspace: &Path) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", "--verify", "HEAD"])
        .current_dir(workspace);
    let (ok, stdout) = run_cmd_bounded(cmd, GIT_HEAD_PROBE_TIMEOUT)?;
    let trimmed = stdout.trim();
    (ok && trimmed.len() >= 7 && is_ascii_hex(trimmed)).then(|| trimmed.to_string())
}

fn inspect_scip_sensitivity_advisory(workspace: &Path, outcome: &mut Doc05AdvisoryOutcome) {
    let (lock_opt, effective_rank, floor_only_strict) = match verify_policy_lock_nofollow(workspace)
    {
        Ok(Some(lock)) => {
            let eff_rank = egress_strictness_rank_exact(&lock.effective_controls.egress_mode);
            let effective_strict = eff_rank.as_ref().is_ok_and(|&rank| rank >= 2);
            let any_strict = policy_lock_egress_strictly_local(&lock).unwrap_or(true);
            let floor_only = eff_rank.is_ok() && any_strict && !effective_strict;
            (Some(lock), Some(eff_rank), floor_only)
        }
        Ok(None) => (None, None, false),
        Err(tamper_msg) => return outcome.record_tamper(tamper_msg),
    };
    if let Some(Err(invalid_msg)) = &effective_rank {
        outcome.record_warning(
            format!("policy_lock_egress=invalid({invalid_msg})"),
            Some(LOCK_EGRESS_INVALID_REMEDIATION),
        );
    } else if floor_only_strict {
        outcome.record_warning(
            "policy_lock_floor=strictly_local_or_invalid(effective_controls looser; SCIP visibility clamped fail-closed to local_only)".to_string(),
            Some(LOCK_FLOOR_INCONSISTENT_REMEDIATION),
        );
    }
    let (constitution, on_disk) = match Constitution::load_from_workspace(workspace) {
        Ok(loaded) => loaded,
        Err(err) if is_os_sandbox_eperm_io(&err) => {
            return outcome
                .record_sandbox_eperm(format!("scip_sensitivity=sandbox_restricted({err})"));
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return outcome.record_tamper(format!(
                "POLICY_TAMPER_DETECTED: DOC-05 constitution denied: {err}"
            ));
        }
        Err(err) => {
            return outcome.record_warning(format!("scip_sensitivity=unreadable({err})"), None);
        }
    };

    let ceiling = effective_repo_scip_ceiling(Some(&constitution), lock_opt.as_ref());
    if ceiling != Sensitivity::LocalOnly {
        outcome.note(format!(
            "scip_sensitivity={}(visible under cloud_llm)",
            ceiling.as_str()
        ));
        return;
    }

    let locked_strictly_local = effective_rank
        .as_ref()
        .is_some_and(|r| r.as_ref().is_ok_and(|&rank| rank >= 2));
    let invalid_egress_clamped = effective_rank.as_ref().is_some_and(Result::is_err);
    let reason = if locked_strictly_local {
        "locked strictly_local by policy.lock.json"
    } else if invalid_egress_clamped {
        "clamped by non-canonical egress_mode in policy.lock.json"
    } else if floor_only_strict {
        "clamped by policy.lock.json parent_controls_floor"
    } else if on_disk && constitution.scip_sensitivity == Some(Sensitivity::LocalOnly) {
        "explicit"
    } else {
        let hint = if lock_opt.is_some() {
            LOCAL_ONLY_LOCKED_REMEDIATION
        } else if fs::symlink_metadata(workspace.join("_genesis/maintainers.toml")).is_ok() {
            LOCAL_ONLY_TEAM_REMEDIATION
        } else if on_disk {
            LOCAL_ONLY_OPTIONAL_REMEDIATION
        } else {
            LOCAL_ONLY_NO_CONSTITUTION_REMEDIATION
        };
        outcome.remediation.get_or_insert_with(|| hint.to_string());
        "default"
    };
    outcome.note(format!(
        "scip_sensitivity=local_only({reason}; hidden under cloud_llm)"
    ));
}

fn read_scip_meta_immutable(
    db_path: &Path,
    workspace_ns: &str,
) -> Result<Option<(String, String)>, String> {
    let uri = encode_sqlite_immutable_uri(db_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let conn = Connection::open_with_flags(&uri, flags)
        .map_err(|err| format!("open immutable cortex_code.sqlite failed: {err}"))?;
    let parse_row =
        |row: &rusqlite::Row<'_>| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?));
    match conn
        .query_row(SQL_SCIP_META_BY_NAMESPACE, params![workspace_ns], parse_row)
        .optional()
    {
        Ok(meta) => Ok(meta),
        Err(err) if err.to_string().contains("no such column") => conn
            .query_row(SQL_SCIP_META_LEGACY, params![], parse_row)
            .optional()
            .map_err(|legacy_err| format!("query legacy scip_meta failed: {legacy_err}")),
        Err(err) if err.to_string().contains("no such table") => Ok(None),
        Err(err) => Err(format!("query scip_meta failed: {err}")),
    }
}

fn inspect_scip_index_staleness(
    opts: &DoctorOptions,
    euid: u32,
    outcome: &mut Doc05AdvisoryOutcome,
) {
    let db_path = opts.cortex_home.join("cortex_code.sqlite");
    let display_path = db_path.display();
    if let Err(tamper_msg) = verify_no_symlink_chain_full(&db_path) {
        return outcome.record_tamper(tamper_msg);
    }
    match open_read_nofollow(&db_path)
        .map(|file| file.metadata().is_ok_and(|meta| meta.uid() == euid))
    {
        Ok(true) => {}
        Ok(false) => {
            return outcome.record_tamper(format!(
                "POLICY_TAMPER_DETECTED: DOC-05 `{display_path}` UID != {euid}"
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return outcome.note("scip_index=absent");
        }
        Err(err) if is_os_sandbox_eperm_io(&err) => {
            return outcome.record_sandbox_eperm(format!(
                "SANDBOX_EPERM: DOC-05 cannot inspect `{display_path}`: {err}"
            ));
        }
        Err(err) => {
            return outcome.record_tamper(format!(
                "POLICY_TAMPER_DETECTED: DOC-05 `{display_path}`: {err}"
            ));
        }
    }

    let workspace_ns = compute_workspace_namespace_readonly(&opts.workspace);
    let (indexed_sha, indexed_at) = match read_scip_meta_immutable(&db_path, &workspace_ns) {
        Ok(Some(meta)) => meta,
        Ok(None) => return outcome.note("scip_index=not_indexed"),
        Err(err) => {
            return outcome.record_warning(
                format!("scip_index=unreadable({err})"),
                Some("Rebuild SCIP code index with `cortex scip index`."),
            );
        }
    };

    let indexed_short: String = indexed_sha.trim().chars().take(10).collect();
    let indexed_label = if indexed_short.is_empty() {
        "unknown"
    } else {
        &indexed_short
    };
    let timestamp = indexed_at.trim();

    let Some(head_sha) = resolve_git_head_sha_readonly(&opts.workspace) else {
        outcome.note(format!(
            "scip_index=indexed(commit={indexed_label}, indexed_at={timestamp}, head=unavailable)"
        ));
        return;
    };

    if commit_shas_match(&indexed_sha, &head_sha) {
        outcome.note(format!(
            "scip_index=fresh(commit={indexed_label}, indexed_at={timestamp})"
        ));
    } else {
        let head_short: String = head_sha.chars().take(10).collect();
        outcome.record_warning(
            format!(
                "scip_index=stale(indexed={indexed_label}, head={head_short}, indexed_at={timestamp})"
            ),
            Some("SCIP index is stale relative to Git HEAD; refresh with `cortex scip index`."),
        );
    }
}

fn inspect_lockfile_placeholders_for_target(
    workspace: &Path,
    target_triple: &str,
    outcome: &mut Doc05AdvisoryOutcome,
) {
    let workspace_lock_path = workspace.join("toolchains.lock.json");
    if let Ok(meta) = fs::symlink_metadata(&workspace_lock_path)
        && !meta.file_type().is_symlink()
        && let Ok(workspace_lock) = load_model_lockfile_nofollow(&workspace_lock_path)
    {
        let workspace_placeholders =
            find_active_target_lockfile_placeholders(&workspace_lock, target_triple);
        if workspace_placeholders.is_empty() {
            outcome.note(format!(
                "workspace_toolchains_lock_target({target_triple})=pinned"
            ));
        } else {
            let joined = workspace_placeholders.join(",");
            let detail = format!(
                "workspace_toolchains_lock_target({target_triple})=placeholders_unpinned({joined})"
            );
            if outcome.warn {
                outcome.record_warning(detail, None);
            } else {
                let remediation = format!(
                    "Workspace `toolchains.lock.json` has `REPLACE_WITH_*` placeholder(s) for `{target_triple}` ({joined}); pin SHA-256 digests before `cortex toolchain install multilingual-e5-small` (`--embedder auto` falls back cleanly)."
                );
                outcome.record_warning(detail, Some(&remediation));
            }
        }
    }

    let Ok(lock) = parse_model_lockfile_str(EMBEDDED_TOOLCHAINS_LOCK_JSON, "embedded lockfile")
    else {
        return;
    };
    let placeholders = find_active_target_lockfile_placeholders(&lock, target_triple);
    if placeholders.is_empty() {
        outcome.note(format!("toolchains_lock_target({target_triple})=pinned"));
        return;
    }
    let joined = placeholders.join(",");
    outcome.remediation.get_or_insert_with(|| {
        format!(
            "Advisory: embedded `toolchains.lock.json` has `REPLACE_WITH_*` placeholder(s) for `{target_triple}` ({joined}); neural install needs pinned digests or `--lockfile <PATH>` (`--embedder auto` falls back cleanly)."
        )
    });
    outcome.note(format!(
        "toolchains_lock_target({target_triple})=placeholders_unpinned({joined})"
    ));
}

/// Run strictly read-only `DOC-05` SCIP sensitivity, immutable-URI staleness, and
/// workspace + embedded `toolchains.lock.json` placeholder checks (`0` writes, `0` heavy inits).
pub(crate) fn run_doc05_scip_and_lockfile_advisories(
    opts: &DoctorOptions,
    euid: u32,
) -> Doc05AdvisoryOutcome {
    let mut outcome = Doc05AdvisoryOutcome::default();
    inspect_scip_sensitivity_advisory(&opts.workspace, &mut outcome);
    inspect_scip_index_staleness(opts, euid, &mut outcome);
    inspect_lockfile_placeholders_for_target(
        &opts.workspace,
        current_model_target_triple(),
        &mut outcome,
    );
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::execute_doctor_checks;
    use cortex_core::db::code_search::upsert_scip_meta_for_namespace;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;

    fn fresh_temp_dir(prefix: &str) -> PathBuf {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128()
            .unwrap_or_else(|_| "12345678".to_string());
        let root =
            std::env::temp_dir().join(format!("{prefix}-{}-{}", std::process::id(), &nonce[..10]));
        let _ = fs::remove_dir_all(&root);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .expect("mkdir temp root");
        root
    }

    fn init_git_repo_with_commit(ws: &Path) -> String {
        fs::create_dir_all(ws).expect("mkdir ws");
        let run = |args: &[&str]| {
            let st = Command::new("git")
                .args(args)
                .current_dir(ws)
                .status()
                .expect("run git");
            assert!(st.success(), "git {args:?} failed");
        };
        run(&["init", "-q"]);
        run(&["config", "user.name", "Cortex Test"]);
        run(&["config", "user.email", "cortex@example.com"]);
        fs::write(ws.join("README.md"), "hello\n").expect("write readme");
        run(&["add", "README.md"]);
        run(&["commit", "-q", "-m", "init"]);
        resolve_git_head_sha_readonly(ws).expect("resolve HEAD sha")
    }

    #[test]
    fn sqlite_immutable_uri_escapes_special_characters_safely() {
        let uri =
            encode_sqlite_immutable_uri(Path::new("/tmp/a dir/db#1?v=2%ok/cortex_code.sqlite"))
                .expect("encode abs uri");
        assert_eq!(
            uri,
            "file:///tmp/a%20dir/db%231%3Fv%3D2%25ok/cortex_code.sqlite?mode=ro&immutable=1"
        );
        let rel = encode_sqlite_immutable_uri(Path::new("rel/code.sqlite")).expect("encode rel");
        assert_eq!(rel, "file:rel/code.sqlite?mode=ro&immutable=1");
        assert!(encode_sqlite_immutable_uri(Path::new("")).is_err());
    }

    #[test]
    fn doc05_scip_sensitivity_surfaces_local_only_and_shareable_advisories() {
        let root = fresh_temp_dir("cx-scip-sens");
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::create_dir_all(&ws).expect("mkdir ws");

        let opts = DoctorOptions {
            workspace: ws.clone(),
            cortex_home: ch.clone(),
            socket_override: None,
            heavy_inits: 0,
        };
        let default_adv = run_doc05_scip_and_lockfile_advisories(&opts, crate::ipc::current_euid());
        assert!(default_adv.failure.is_none());
        assert!(!default_adv.warn);
        let def_joined = default_adv.detail_parts.join("; ");
        assert!(
            def_joined.contains("scip_sensitivity=local_only(default; hidden under cloud_llm)"),
            "{def_joined}"
        );
        assert!(!ch.exists());

        let mut c = Constitution::default_profile();
        c.scip_sensitivity = Some(Sensitivity::Shareable);
        c.write_to_workspace_nofollow(&ws)
            .expect("write constitution");
        let share_adv = run_doc05_scip_and_lockfile_advisories(&opts, crate::ipc::current_euid());
        assert!(share_adv.failure.is_none());
        let share_joined = share_adv.detail_parts.join("; ");
        assert!(
            share_joined.contains("scip_sensitivity=shareable(visible under cloud_llm)"),
            "{share_joined}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn doc05_default_local_only_hint_tracks_constitution_and_lock_state() {
        let root = fresh_temp_dir("cx-scip-hint");
        let ws = root.join("ws");
        fs::create_dir_all(&ws).expect("mkdir ws");
        let hint = |ws: &Path| {
            let mut outcome = Doc05AdvisoryOutcome::default();
            inspect_scip_sensitivity_advisory(ws, &mut outcome);
            outcome.remediation.unwrap_or_default()
        };
        assert_eq!(hint(&ws), LOCAL_ONLY_NO_CONSTITUTION_REMEDIATION);
        assert!(hint(&ws).contains("cortex init --target <harness> --full-power"));

        let c = cortex_core::policy_ratchet::build_constitution_from_template(
            cortex_core::policy_ratchet::PolicyTemplateKind::Balanced,
            Some("hint/app"),
        );
        c.write_to_workspace_nofollow(&ws).expect("write constitution");
        assert_eq!(hint(&ws), LOCAL_ONLY_OPTIONAL_REMEDIATION);
        assert!(hint(&ws).contains("cortex init --full-power"));
        fs::write(ws.join("_genesis/maintainers.toml"), "").expect("maintainers");
        assert_eq!(hint(&ws), LOCAL_ONLY_TEAM_REMEDIATION);
        fs::remove_file(ws.join("_genesis/maintainers.toml")).expect("rm maintainers");

        let controls = cortex_core::policy_ratchet::PolicyControls::from_template(
            cortex_core::policy_ratchet::PolicyTemplateKind::Balanced,
        );
        let lock = cortex_core::policy_ratchet::compute_policy_lock(
            &ws,
            &controls,
            &["template:balanced".to_string()],
        )
        .expect("compute lock");
        cortex_core::policy_ratchet::write_policy_lock_nofollow(&ws, &lock).expect("write lock");
        assert_eq!(hint(&ws), LOCAL_ONLY_LOCKED_REMEDIATION);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn doc05_strictly_local_explicit_and_inconsistent_floor_locks() {
        use cortex_core::policy_ratchet::{
            PolicyControls, PolicyTemplateKind, build_constitution_from_template,
            compute_policy_lock, compute_policy_lock_with_parent_floor, write_policy_lock_nofollow,
        };
        let root = fresh_temp_dir("cx-scip-locks");
        let inspect = |ws: &Path| {
            let mut outcome = Doc05AdvisoryOutcome::default();
            inspect_scip_sensitivity_advisory(ws, &mut outcome);
            outcome
        };

        // Strict lock: reported as locked, with no opt-in hint.
        let strict_ws = root.join("strict");
        fs::create_dir_all(&strict_ws).expect("mkdir");
        let mut shareable = build_constitution_from_template(PolicyTemplateKind::Strict, Some("s/app"));
        shareable.scip_sensitivity = Some(Sensitivity::Shareable);
        shareable.write_to_workspace_nofollow(&strict_ws).expect("constitution");
        let strict = PolicyControls::from_template(PolicyTemplateKind::Strict);
        let lock = compute_policy_lock(&strict_ws, &strict, &["template:strict".to_string()])
            .expect("lock");
        write_policy_lock_nofollow(&strict_ws, &lock).expect("write lock");
        let out = inspect(&strict_ws);
        assert!(out.detail_parts.join("; ").contains("locked strictly_local"), "{:?}", out.detail_parts);
        assert!(out.remediation.is_none() && !out.warn);

        // Explicit `local_only`: no hint.
        let explicit_ws = root.join("explicit");
        fs::create_dir_all(&explicit_ws).expect("mkdir");
        let mut local = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("e/app"));
        local.scip_sensitivity = Some(Sensitivity::LocalOnly);
        local.write_to_workspace_nofollow(&explicit_ws).expect("constitution");
        let out = inspect(&explicit_ws);
        assert!(out.detail_parts.join("; ").contains("local_only(explicit"));
        assert!(out.remediation.is_none());

        // A `strictly_local` parent floor with looser effective controls is flagged, and the
        // visibility line reports fail-closed `local_only` clamping per `ADR-20261225-3DE7CC`.
        let floor_ws = root.join("floor");
        fs::create_dir_all(&floor_ws).expect("mkdir");
        shareable.write_to_workspace_nofollow(&floor_ws).expect("constitution");
        let cloud = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let anomalous = compute_policy_lock_with_parent_floor(
            &floor_ws,
            &cloud,
            &["template:balanced".to_string()],
            Some(&strict),
        )
        .expect("lock");
        write_policy_lock_nofollow(&floor_ws, &anomalous).expect("write lock");
        let out = inspect(&floor_ws);
        let joined = out.detail_parts.join("; ");
        assert!(out.warn, "{joined}");
        assert!(joined.contains("policy_lock_floor=strictly_local_or_invalid"), "{joined}");
        assert!(!joined.contains("follows effective_controls"), "{joined}");
        assert!(
            joined.contains(
                "scip_sensitivity=local_only(clamped by policy.lock.json parent_controls_floor; hidden under cloud_llm)"
            ),
            "{joined}"
        );
        assert_eq!(out.remediation.as_deref(), Some(LOCK_FLOOR_INCONSISTENT_REMEDIATION));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn doc05_immutable_scip_staleness_creates_zero_wal_or_shm_sidecars() {
        let root = fresh_temp_dir("cx-scip-imm");
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&ch)
            .expect("mkdir ch");
        let head_sha = init_git_repo_with_commit(&ws);
        let ws_ns = compute_workspace_namespace_readonly(&ws);

        let code_db = ch.join("cortex_code.sqlite");
        {
            let conn = Connection::open(&code_db).expect("open seed code db");
            let _: String = conn
                .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))
                .expect("set WAL mode");
            conn.execute_batch(cortex_core::CORTEX_CODE_SQLITE_DDL)
                .expect("init DDL");
            upsert_scip_meta_for_namespace(
                &conn,
                &ws_ns,
                "0.4.0",
                "0000000000000000000000000000000000000000",
                "2026-12-01T00:00:00Z",
            )
            .expect("upsert stale scip_meta");
            let _: (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .expect("checkpoint");
        }
        let wal_path = ch.join("cortex_code.sqlite-wal");
        let shm_path = ch.join("cortex_code.sqlite-shm");
        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_file(&shm_path);
        assert!(!wal_path.exists());
        assert!(!shm_path.exists());

        let report = execute_doctor_checks(&DoctorOptions {
            workspace: ws.clone(),
            cortex_home: ch.clone(),
            socket_override: Some(root.join("missing.sock")),
            heavy_inits: 0,
        });
        assert_eq!(
            report.exit_code, 0,
            "stale SCIP must remain non-fatal: {report:?}"
        );
        assert_eq!(report.heavy_inits, 0);
        let doc05 = report
            .checks
            .iter()
            .find(|c| c.id == "DOC-05")
            .expect("DOC-05 present");
        assert_eq!(doc05.status, "warn", "detail={}", doc05.detail);
        assert!(
            doc05.detail.contains("scip_index=stale("),
            "detail={}",
            doc05.detail
        );
        assert!(
            !wal_path.exists() && !shm_path.exists(),
            "immutable=1 probe MUST create 0 -wal/-shm sidecar files"
        );
        assert!(
            !ws.join(".git/cortex").exists(),
            "doctor must never create .git/cortex"
        );

        {
            let conn = Connection::open(&code_db).expect("reopen seed code db");
            upsert_scip_meta_for_namespace(
                &conn,
                &ws_ns,
                "0.4.0",
                &head_sha,
                "2026-12-06T00:00:00Z",
            )
            .expect("upsert fresh scip_meta");
            let _: (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .expect("checkpoint");
        }
        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_file(&shm_path);

        let fresh_report = execute_doctor_checks(&DoctorOptions {
            workspace: ws.clone(),
            cortex_home: ch.clone(),
            socket_override: Some(root.join("missing.sock")),
            heavy_inits: 0,
        });
        assert_eq!(fresh_report.exit_code, 0);
        let fresh_doc05 = fresh_report
            .checks
            .iter()
            .find(|c| c.id == "DOC-05")
            .expect("DOC-05 present");
        assert_eq!(fresh_doc05.status, "ok", "detail={}", fresh_doc05.detail);
        assert!(
            fresh_doc05.detail.contains("scip_index=fresh("),
            "detail={}",
            fresh_doc05.detail
        );
        assert!(
            !wal_path.exists() && !shm_path.exists(),
            "fresh immutable=1 probe MUST create 0 -wal/-shm sidecar files"
        );

        let _ = fs::remove_dir_all(&root);
    }

    const SYNTHETIC_UNPINNED_LINUX_LOCK_JSON: &str = r#"{
  "schema_version": "3.8.0",
  "models": {
    "multilingual-e5-small": {
      "version": "1.0.0",
      "artifacts": {
        "model.safetensors": {
          "url": "https://huggingface.co/intfloat/multilingual-e5-small/resolve/614241f622f53c4eeff9890bdc4f31cfecc418b3/model.safetensors",
          "sha256": "1a55775f53449dac10a2bcbc312469fac40b96d53198c407081a831f81c98477",
          "max_bytes": 536870912
        },
        "sentencepiece.bpe.model": {
          "url": "https://huggingface.co/intfloat/multilingual-e5-small/resolve/614241f622f53c4eeff9890bdc4f31cfecc418b3/sentencepiece.bpe.model",
          "sha256": "cfc8146abe2a0488e9e2a0c56de7952f7c11ab059eca145a0a727afce0db2865",
          "max_bytes": 16777216
        },
        "model_qint8.onnx": {
          "url": "https://github.com/burakakca/cortex-os/releases/download/REPLACE_WITH_IMMUTABLE_ASSET_TAG/multilingual-e5-small-model_qint8.onnx",
          "sha256": "REPLACE_WITH_SHA256_E5_SMALL_ORT_PORTABLE_QINT8_ONNX",
          "max_bytes": 536870912
        },
        "model_unfused_qint8.onnx": {
          "url": "https://github.com/burakakca/cortex-os/releases/download/REPLACE_WITH_IMMUTABLE_ASSET_TAG/multilingual-e5-small-model_unfused_qint8.onnx",
          "sha256": "REPLACE_WITH_SHA256_E5_SMALL_TRACT_UNFUSED_QINT8_ONNX",
          "max_bytes": 536870912
        },
        "libonnxruntime.so:linux-gnu-x86_64": {
          "url": "https://github.com/microsoft/onnxruntime/releases/download/v1.31.0/onnxruntime-linux-x64-1.31.0.tgz",
          "archive_sha256": "REPLACE_WITH_SHA256_ORT_1_31_0_LINUX_X64_TGZ",
          "extract_member": "onnxruntime-linux-x64-1.31.0/lib/libonnxruntime.so.1.31.0",
          "sha256": "REPLACE_WITH_SHA256_ORT_1_31_0_LINUX_X64_SO",
          "max_bytes": 134217728
        },
        "libonnxruntime.so:linux-gnu-arm64": {
          "url": "https://github.com/microsoft/onnxruntime/releases/download/v1.31.0/onnxruntime-linux-aarch64-1.31.0.tgz",
          "archive_sha256": "REPLACE_WITH_SHA256_ORT_1_31_0_LINUX_AARCH64_TGZ",
          "extract_member": "onnxruntime-linux-aarch64-1.31.0/lib/libonnxruntime.so.1.31.0",
          "sha256": "REPLACE_WITH_SHA256_ORT_1_31_0_LINUX_AARCH64_SO",
          "max_bytes": 134217728
        }
      }
    }
  }
}"#;

    #[test]
    fn doc05_embedded_lockfile_has_zero_placeholders_and_detector_flags_synthetic_unpinned() {
        let embedded = parse_model_lockfile_str(EMBEDDED_TOOLCHAINS_LOCK_JSON, "embedded")
            .expect("parse embedded lockfile");
        for target in [
            "darwin-arm64",
            "darwin-x86_64",
            "linux-gnu-x86_64",
            "linux-gnu-arm64",
            "linux-musl-x86_64",
            "linux-musl-arm64",
        ] {
            let hits = find_active_target_lockfile_placeholders(&embedded, target);
            assert!(
                hits.is_empty(),
                "embedded toolchains.lock.json must have 0 placeholders for `{target}` post-DF-314-18: {hits:?}"
            );
        }

        let synthetic =
            parse_model_lockfile_str(SYNTHETIC_UNPINNED_LINUX_LOCK_JSON, "synthetic-unpinned")
                .expect("parse synthetic lockfile");
        assert!(
            find_active_target_lockfile_placeholders(&synthetic, "darwin-arm64").is_empty(),
            "darwin-arm64 pins in synthetic lockfile should remain pinned"
        );
        for linux_target in [
            "linux-gnu-x86_64",
            "linux-gnu-arm64",
            "linux-musl-x86_64",
            "linux-musl-arm64",
        ] {
            let linux_hits = find_active_target_lockfile_placeholders(&synthetic, linux_target);
            assert!(
                !linux_hits.is_empty(),
                "placeholder detector must flag synthetic REPLACE_WITH_* entries for `{linux_target}`"
            );
        }
    }

    #[test]
    fn df31701_doc05_stale_and_unreadable_remediation_use_cortex_scip_index() {
        let root = fresh_temp_dir("cx-df31701");
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&ch)
            .expect("mkdir ch");
        let _head_sha = init_git_repo_with_commit(&ws);
        let ws_ns = compute_workspace_namespace_readonly(&ws);
        let code_db = ch.join("cortex_code.sqlite");

        // 1. Stale SCIP index remediation must recommend `cortex scip index` (never `cortex scip run`).
        {
            let conn = Connection::open(&code_db).expect("open seed code db");
            conn.execute_batch(cortex_core::CORTEX_CODE_SQLITE_DDL)
                .expect("init DDL");
            upsert_scip_meta_for_namespace(
                &conn,
                &ws_ns,
                "0.4.0",
                "1111111111111111111111111111111111111111",
                "2026-12-01T00:00:00Z",
            )
            .expect("upsert stale meta");
        }
        let stale_opts = DoctorOptions {
            workspace: ws.clone(),
            cortex_home: ch.clone(),
            socket_override: Some(root.join("missing.sock")),
            heavy_inits: 0,
        };
        let stale_adv =
            run_doc05_scip_and_lockfile_advisories(&stale_opts, crate::ipc::current_euid());
        assert!(stale_adv.failure.is_none());
        assert!(stale_adv.warn);
        let stale_rem = stale_adv
            .remediation
            .as_deref()
            .expect("stale SCIP remediation present");
        assert!(stale_rem.contains("cortex scip index"), "{stale_rem}");
        assert!(!stale_rem.contains("cortex scip run"), "{stale_rem}");

        // 2. Unreadable/corrupt SCIP index remediation must also recommend `cortex scip index`.
        fs::write(&code_db, b"not-a-valid-sqlite-database").expect("write corrupt db");
        let corrupt_adv =
            run_doc05_scip_and_lockfile_advisories(&stale_opts, crate::ipc::current_euid());
        assert!(corrupt_adv.failure.is_none());
        assert!(corrupt_adv.warn);
        let corrupt_detail = corrupt_adv.detail_parts.join("; ");
        assert!(
            corrupt_detail.contains("scip_index=unreadable("),
            "{corrupt_detail}"
        );
        let corrupt_rem = corrupt_adv
            .remediation
            .as_deref()
            .expect("unreadable SCIP remediation present");
        assert!(corrupt_rem.contains("cortex scip index"), "{corrupt_rem}");
        assert!(!corrupt_rem.contains("cortex scip run"), "{corrupt_rem}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn df31418_doc05_active_target_placeholder_matrix_and_zero_writes() {
        let root = fresh_temp_dir("cx-df31418");
        let ws = root.join("ws");
        fs::create_dir_all(&ws).expect("mkdir ws");
        let lock_path = ws.join("toolchains.lock.json");

        // 1. Synthetic unpinned workspace lockfile triggers non-fatal DOC-05 warn for Linux targets
        //    while embedded lockfile reports pinned across all targets post-DF-314-18.
        fs::write(&lock_path, SYNTHETIC_UNPINNED_LINUX_LOCK_JSON)
            .expect("write synthetic unpinned workspace lockfile");
        let before_entries: Vec<_> = fs::read_dir(&ws)
            .expect("read_dir before")
            .map(|e| e.expect("entry").file_name())
            .collect();

        for linux_target in [
            "linux-gnu-x86_64",
            "linux-gnu-arm64",
            "linux-musl-x86_64",
            "linux-musl-arm64",
        ] {
            let mut outcome = Doc05AdvisoryOutcome::default();
            inspect_lockfile_placeholders_for_target(&ws, linux_target, &mut outcome);
            assert!(
                outcome.failure.is_none(),
                "{linux_target} placeholder warning must stay non-fatal: {:?}",
                outcome.failure
            );
            assert!(
                outcome.warn,
                "{linux_target} workspace placeholders must trigger non-fatal DOC-05 warn"
            );
            let detail = outcome.detail_parts.join("; ");
            assert!(
                detail.contains(&format!(
                    "workspace_toolchains_lock_target({linux_target})=placeholders_unpinned("
                )),
                "{linux_target}: {detail}"
            );
            assert!(
                detail.contains(&format!("toolchains_lock_target({linux_target})=pinned")),
                "{linux_target}: {detail}"
            );
            let rem = outcome
                .remediation
                .as_deref()
                .expect("placeholder remediation present");
            assert!(
                rem.contains("REPLACE_WITH_*") && rem.contains("--embedder auto"),
                "{linux_target}: {rem}"
            );
        }

        // 2. Pinned EMBEDDED_TOOLCHAINS_LOCK_JSON reports zero warnings across all 6 target triples.
        fs::write(&lock_path, EMBEDDED_TOOLCHAINS_LOCK_JSON)
            .expect("write pinned workspace lockfile");
        for target in [
            "darwin-arm64",
            "darwin-x86_64",
            "linux-gnu-x86_64",
            "linux-gnu-arm64",
            "linux-musl-x86_64",
            "linux-musl-arm64",
        ] {
            let mut pinned_outcome = Doc05AdvisoryOutcome::default();
            inspect_lockfile_placeholders_for_target(&ws, target, &mut pinned_outcome);
            assert!(
                pinned_outcome.failure.is_none(),
                "{target}: {:?}",
                pinned_outcome.failure
            );
            assert!(
                !pinned_outcome.warn,
                "{target}: unexpected warn {:?}",
                pinned_outcome.detail_parts
            );
            let pinned_detail = pinned_outcome.detail_parts.join("; ");
            assert!(
                pinned_detail.contains(&format!(
                    "workspace_toolchains_lock_target({target})=pinned"
                )),
                "{target}: {pinned_detail}"
            );
            assert!(
                pinned_detail.contains(&format!("toolchains_lock_target({target})=pinned")),
                "{target}: {pinned_detail}"
            );
        }

        let after_entries: Vec<_> = fs::read_dir(&ws)
            .expect("read_dir after")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(before_entries, after_entries, "DOC-05 must create 0 files");
        assert_eq!(
            fs::read_to_string(&lock_path).expect("read lockfile after"),
            EMBEDDED_TOOLCHAINS_LOCK_JSON
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn doc05_distinguishes_invalid_effective_egress_and_preserves_first_warning_remediation() {
        use cortex_core::policy_ratchet::{
            PolicyControls, PolicyTemplateKind, compute_policy_lock_with_parent_floor,
            write_policy_lock_nofollow,
        };
        use std::os::unix::fs::PermissionsExt;

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-doc05-egress-{}", &nonce[..12]));
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();
        fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).unwrap();

        // 1. Any non-canonical/unrecognized `effective_controls.egress_mode` (`"STRICTLY_LOCAL"`,
        //    `"CLOUD_LLM"`, `"bogus"`) with `scip_sensitivity: shareable` warns about invalid
        //    effective egress (`LOCK_EGRESS_INVALID_REMEDIATION`) and reports fail-closed clamping
        //    without ever blaming `parent_controls_floor` or falling through to `"default"`.
        let mut shareable_doc = cortex_core::policy_ratchet::build_constitution_from_template(
            PolicyTemplateKind::Balanced,
            Some("demo/app"),
        );
        shareable_doc.scip_sensitivity = Some(Sensitivity::Shareable);
        shareable_doc.write_to_workspace_nofollow(&ws).unwrap();
        for bad_mode in ["STRICTLY_LOCAL", "CLOUD_LLM", "bogus"] {
            let mut bad_eff = PolicyControls::from_template(PolicyTemplateKind::Balanced);
            bad_eff.egress_mode = bad_mode.to_string();
            let bad_lock =
                compute_policy_lock_with_parent_floor(&ws, &bad_eff, &[], None).unwrap();
            write_policy_lock_nofollow(&ws, &bad_lock).unwrap();
            let mut out_bad = Doc05AdvisoryOutcome::default();
            inspect_scip_sensitivity_advisory(&ws, &mut out_bad);
            assert!(out_bad.warn, "mode={bad_mode}");
            assert_eq!(
                out_bad.remediation.as_deref(),
                Some(LOCK_EGRESS_INVALID_REMEDIATION),
                "mode={bad_mode}"
            );
            let joined_bad = out_bad.detail_parts.join("; ");
            assert!(
                joined_bad.contains("policy_lock_egress=invalid("),
                "mode={bad_mode}: expected invalid effective egress warning, got: {joined_bad}"
            );
            assert!(
                joined_bad.contains("clamped by non-canonical egress_mode in policy.lock.json"),
                "mode={bad_mode}: expected non-canonical clamping reason, got: {joined_bad}"
            );
            assert!(
                !joined_bad.contains("policy_lock_floor=")
                    && !joined_bad.contains("(default;")
                    && !joined_bad.contains("locked strictly_local by policy.lock.json"),
                "mode={bad_mode}: must not blame parent_controls_floor, say default, or contradict warning: {joined_bad}"
            );
        }

        // 1b. Canonical `"cloud_llm"` effective_controls + invalid `"bogus"` parent_controls_floor
        //     warns via `LOCK_FLOOR_INCONSISTENT_REMEDIATION` and reports floor-clamped `local_only`.
        let cloud_eff = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let mut bad_floor = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        bad_floor.egress_mode = "bogus".to_string();
        let bad_floor_lock =
            compute_policy_lock_with_parent_floor(&ws, &cloud_eff, &[], Some(&bad_floor)).unwrap();
        write_policy_lock_nofollow(&ws, &bad_floor_lock).unwrap();
        let mut out_floor = Doc05AdvisoryOutcome::default();
        inspect_scip_sensitivity_advisory(&ws, &mut out_floor);
        assert!(out_floor.warn);
        assert_eq!(
            out_floor.remediation.as_deref(),
            Some(LOCK_FLOOR_INCONSISTENT_REMEDIATION)
        );
        let joined_floor = out_floor.detail_parts.join("; ");
        assert!(
            joined_floor.contains("policy_lock_floor=strictly_local_or_invalid(")
                && joined_floor.contains(
                    "scip_sensitivity=local_only(clamped by policy.lock.json parent_controls_floor; hidden under cloud_llm)"
                ),
            "expected floor-clamped local_only advisory, got: {joined_floor}"
        );

        // 2. When `LOCK_FLOOR_INCONSISTENT_REMEDIATION` already triggered `warn == true`, a later
        //    warning (such as stale SCIP index) must not overwrite the lock-floor remediation;
        //    when the first warning carried `remediation: None`, a later warning fills it in.
        let mut out_preserve = Doc05AdvisoryOutcome::default();
        out_preserve.record_warning("first_warn".into(), Some(LOCK_FLOOR_INCONSISTENT_REMEDIATION));
        out_preserve.record_warning(
            "scip_index=stale(indexed=aaaa, head=bbbb, indexed_at=t)".into(),
            Some("SCIP index is stale relative to Git HEAD; refresh with `cortex scip index`."),
        );
        assert_eq!(
            out_preserve.remediation.as_deref(),
            Some(LOCK_FLOOR_INCONSISTENT_REMEDIATION)
        );

        let mut out_fill = Doc05AdvisoryOutcome::default();
        out_fill.record_warning("scip_sensitivity=unreadable(err)".into(), None);
        out_fill.record_warning(
            "scip_index=stale(indexed=aaaa, head=bbbb, indexed_at=t)".into(),
            Some("SCIP index is stale relative to Git HEAD; refresh with `cortex scip index`."),
        );
        assert_eq!(
            out_fill.remediation.as_deref(),
            Some("SCIP index is stale relative to Git HEAD; refresh with `cortex scip index`.")
        );

        let _ = fs::remove_dir_all(&root);
    }
}
