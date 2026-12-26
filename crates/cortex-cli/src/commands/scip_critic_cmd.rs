//! `cortex scip` (`index` / `ingest`) and `cortex critic` (`3-Hop` Chess Critic) CLI handlers.

#![forbid(unsafe_code)]

use super::common::{
    check_not_shallow_repo, emit_cli_json_error, read_nofollow_utf8_bounded,
    resolve_cortex_home_dir, resolve_home_dir_opt, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::cli::{parse_scip_sensitivity_arg, CriticArgs, ScipArgs, ScipSubcommand};
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use crate::ipc::{resolve_default_socket_path, ClientConnectOptions, IpcClient, RunScipRequest};
use crate::rule_synth_gate::{
    check_draft_yaml_locked_rule_severities, validate_and_stage_rule_bundle_with_guard,
    DualAgentRuleBundle,
};
use crate::scip_runner::{
    materialize_trusted_sandbox_assets, resolve_git_head_sha, run_full_scip_pipeline,
    verify_scip_regular_file_within_root, ScipPipelineContext, WorkspaceScipCoordinator,
    DEFAULT_DEBOUNCE_WINDOW, DEFAULT_SCIP_TIMEOUT, MAX_SCIP_TIMEOUT_SECS, MIN_SCIP_TIMEOUT_SECS,
};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::ipc_auth::{
    ensure_ws_cap_token, resolve_cortex_git_token_path, validate_scip_relative_path,
};
use cortex_core::{
    effective_repo_scip_ceiling, load_packs_from_dir_nofollow,
    resolve_effective_scip_sensitivity, CriticFinding, CriticPackError, Sensitivity,
    SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES,
};
use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

fn emit_scip_err(
    json: bool,
    code: CanonicalExitCode,
    err_code: Option<&str>,
    msg: &str,
) -> ExitCode {
    if json {
        emit_cli_json_error(code, err_code, msg);
    } else {
        eprintln!("{msg}");
    }
    ExitCode::from(code)
}

pub(crate) fn validate_scip_timeout_secs(timeout_secs: Option<u64>) -> Result<Duration, String> {
    match timeout_secs {
        None => Ok(DEFAULT_SCIP_TIMEOUT),
        Some(secs) if (MIN_SCIP_TIMEOUT_SECS..=MAX_SCIP_TIMEOUT_SECS).contains(&secs) => {
            Ok(Duration::from_secs(secs))
        }
        Some(secs) => Err(format!(
            "invalid --timeout {secs}: must be between {MIN_SCIP_TIMEOUT_SECS} and {MAX_SCIP_TIMEOUT_SECS} seconds"
        )),
    }
}

pub(crate) fn resolve_scip_socket_path(
    explicit_socket: Option<PathBuf>,
    explicit_cortex_home: Option<&Path>,
) -> PathBuf {
    explicit_socket
        .or_else(|| explicit_cortex_home.map(|h| h.join("run/daemon.sock")))
        .unwrap_or_else(resolve_default_socket_path)
}

pub(crate) fn resolve_local_scip_sensitivity(
    canon_ws: &Path,
    requested: Option<Sensitivity>,
) -> Result<Sensitivity, (CanonicalExitCode, String)> {
    if requested.is_some_and(|s| s != Sensitivity::LocalOnly)
        && let Err(msg) =
            crate::ipc::peer_process::ensure_human_non_subagent_process("cortex scip --sensitivity")
    {
        return Err((CanonicalExitCode::PolicyTamperDetected, msg));
    }
    let lock_opt = cortex_core::verify_policy_lock_nofollow(canon_ws).map_err(|msg| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: {msg}"),
        )
    })?;
    let (constitution, _) =
        cortex_core::Constitution::load_from_workspace(canon_ws).map_err(|e| {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}"),
            )
        })?;
    if let Some(ref lock) = lock_opt {
        let ax_errs = cortex_core::check_required_axioms(&lock.effective_controls, &constitution);
        if !ax_errs.is_empty() {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")),
            ));
        }
    }
    let repo_ceiling = effective_repo_scip_ceiling(Some(&constitution), lock_opt.as_ref());
    resolve_effective_scip_sensitivity(requested, repo_ceiling).map_err(|msg| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: {msg}"),
        )
    })
}

pub fn run_scip_cli(args: ScipArgs) -> ExitCode {
    let (is_ingest_only, opts) = match args.action {
        Some(ScipSubcommand::Index(o)) => (false, o),
        Some(ScipSubcommand::Ingest(o)) => (true, o),
        None => (false, args.opts),
    };
    let effective_timeout = match validate_scip_timeout_secs(opts.timeout_secs) {
        Ok(d) => d,
        Err(e) => return emit_scip_err(opts.json, CanonicalExitCode::ShallowRepoOrUsage, None, &e),
    };
    let requested_sensitivity = match opts
        .sensitivity
        .as_deref()
        .map(parse_scip_sensitivity_arg)
        .transpose()
    {
        Ok(s) => s,
        Err(e) => return emit_scip_err(opts.json, CanonicalExitCode::ShallowRepoOrUsage, None, &e),
    };
    let ws = match resolve_workspace_or_cwd(opts.workspace) {
        Ok(w) => w,
        Err(e) => return emit_scip_err(opts.json, CanonicalExitCode::ShallowRepoOrUsage, None, &e),
    };
    if let Err(code) = check_not_shallow_repo(&ws) {
        return ExitCode::from(code);
    }
    let canon_ws = match fs::canonicalize(&ws) {
        Ok(c) => c,
        Err(e) => {
            return emit_scip_err(
                opts.json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("failed canonicalizing workspace {}: {e}", ws.display()),
            );
        }
    };

    if is_ingest_only {
        let Some(scip_file) = opts.scip_file.as_deref() else {
            return emit_scip_err(
                opts.json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                "cortex scip ingest requires `--scip-file <path>`",
            );
        };
        let raw_scip = if scip_file.is_absolute() { scip_file.to_path_buf() } else { canon_ws.join(scip_file) };
        let target_scip = match verify_scip_regular_file_within_root(&raw_scip, &canon_ws) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return emit_scip_err(
                    opts.json,
                    CanonicalExitCode::PolicyTamperDetected,
                    None,
                    &format!(
                        "{}: cortex scip ingest rejected '{}': {e}",
                        CanonicalExitCode::PolicyTamperDetected.symbol(),
                        raw_scip.display()
                    ),
                );
            }
            Err(e) => {
                return emit_scip_err(
                    opts.json,
                    CanonicalExitCode::ShallowRepoOrUsage,
                    None,
                    &format!("cortex scip ingest failed: {e}"),
                );
            }
        };
        return run_scip_ingest_local(
            &canon_ws,
            &target_scip,
            requested_sensitivity,
            opts.cortex_home.as_deref(),
            opts.code_db,
            opts.json,
        );
    }

    let scip_relative_path = if let Some(sf) = opts.scip_file.as_deref() {
        let rel_str = if sf.is_absolute() {
            match sf.strip_prefix(&canon_ws) {
                Ok(rel) => rel.to_string_lossy().into_owned(),
                Err(_) => {
                    return emit_scip_err(
                        opts.json,
                        CanonicalExitCode::ShallowRepoOrUsage,
                        None,
                        &format!(
                            "cortex scip: --scip-file {} must reside inside workspace {}",
                            sf.display(),
                            canon_ws.display()
                        ),
                    );
                }
            }
        } else {
            sf.to_string_lossy().into_owned()
        };
        if let Err(e) = validate_scip_relative_path(&rel_str) {
            return emit_scip_err(
                opts.json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("cortex scip: invalid relative path '{rel_str}': {e}"),
            );
        }
        Some(rel_str)
    } else {
        None
    };

    let rpc_req = RunScipRequest {
        force: opts.force,
        offline: opts.offline,
        ci_ephemeral: opts.ci_ephemeral,
        scip_relative_path,
        custom_cmd: opts.cmd,
        namespace: None,
        timeout_secs: opts.timeout_secs,
        sensitivity: requested_sensitivity.map(|s| s.as_str().to_string()),
    };

    if !opts.direct {
        if let Ok((_, token_path)) = resolve_cortex_git_token_path(&canon_ws)
            && fs::symlink_metadata(&token_path)
                .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return emit_scip_err(
                opts.json,
                CanonicalExitCode::PolicyTamperDetected,
                None,
                &format!(
                    "{}: refusing symlinked workspace capability token at {}",
                    CanonicalExitCode::PolicyTamperDetected.symbol(),
                    token_path.display()
                ),
            );
        }
        if let Err(e) = ensure_ws_cap_token(&canon_ws) {
            let code = if e.kind() == io::ErrorKind::PermissionDenied {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::SandboxUnavailable
            };
            return emit_scip_err(
                opts.json,
                code,
                None,
                &format!(
                    "{}: failed initializing workspace capability token for {}: {e}",
                    CanonicalExitCode::PolicyTamperDetected.symbol(),
                    canon_ws.display()
                ),
            );
        }
        let Ok(rt) = crate::runtime_init::build_current_thread_tokio_runtime() else {
            return emit_scip_err(
                opts.json,
                CanonicalExitCode::SandboxUnavailable,
                None,
                "failed building tokio runtime",
            );
        };
        let connect_opts = ClientConnectOptions {
            socket_path: resolve_scip_socket_path(opts.socket, opts.cortex_home.as_deref()),
            workspace_dir: canon_ws,
            requested_egress_mode: std::env::var("CORTEX_EGRESS_MODE").ok(),
            local_endpoint_verified: false,
            origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
            timeout: Duration::from_secs(5),
        };
        let ipc_res = rt.block_on(async move {
            let mut client = IpcClient::connect_and_handshake(&connect_opts, resolve_cortex_git_token_path).await?;
            client.run_scip(rpc_req).await
        });
        return match ipc_res {
            Ok(resp) => {
                if opts.json {
                    crate::fmt::print_json(&resp);
                } else if resp.exit_code == EXIT_OK {
                    println!(
                        "cortex scip: OK (symbols={}, relations={}, singleflight={}, debounced={})",
                        resp.ingested_symbols, resp.ingested_relations, resp.deduplicated_singleflight, resp.debounced_cached
                    );
                } else {
                    eprintln!("cortex scip failed (exit={}): {}", resp.exit_code, resp.message);
                }
                ExitCode::from(resp.exit_code)
            }
            Err(e) => {
                let msg = format!("cortex scip UDS broker error: {e}");
                let code = if e.kind() == io::ErrorKind::PermissionDenied {
                    CanonicalExitCode::PolicyTamperDetected
                } else {
                    CanonicalExitCode::IpcProtocolError
                };
                let err_code = crate::commands::service_lifecycle::classify_hello_mismatch_code(&msg);
                emit_scip_err(opts.json, code, err_code.as_deref(), &msg)
            }
        };
    }

    let Some(home_dir) = resolve_home_dir_opt() else {
        return emit_scip_err(
            opts.json,
            CanonicalExitCode::SandboxUnavailable,
            None,
            "HOME environment variable is required for direct SCIP sandbox execution",
        );
    };
    let effective_sensitivity =
        match resolve_local_scip_sensitivity(&canon_ws, requested_sensitivity) {
            Ok(s) => s,
            Err((code, msg)) => return emit_scip_err(opts.json, code, None, &msg),
        };
    let explicit_cortex_home = opts.cortex_home.clone();
    let cortex_home = opts.cortex_home.unwrap_or_else(resolve_cortex_home_dir);
    let code_pool = match super::common::open_local_cli_code_db_only(
        explicit_cortex_home.as_deref(),
        None,
        opts.code_db,
    ) {
        Ok(pool) => pool,
        Err(e) => {
            let code = if e.contains("POLICY_TAMPER_DETECTED") {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::SandboxUnavailable
            };
            return emit_scip_err(opts.json, code, None, &e);
        }
    };
    let (seatbelt_profile, linux_script) = match (opts.profile, opts.linux_sandbox_script) {
        (Some(sb), Some(lx)) => (sb, lx),
        (sb_opt, lx_opt) => match materialize_trusted_sandbox_assets(&cortex_home) {
            Ok((tsb, tlx)) => (sb_opt.unwrap_or(tsb), lx_opt.unwrap_or(tlx)),
            Err(e) => {
                return emit_scip_err(
                    opts.json,
                    CanonicalExitCode::PolicyTamperDetected,
                    None,
                    &format!(
                        "{}: failed materializing trusted sandbox assets in {}: {e}",
                        CanonicalExitCode::PolicyTamperDetected.symbol(),
                        cortex_home.display()
                    ),
                );
            }
        },
    };
    let coordinator = WorkspaceScipCoordinator::new(DEFAULT_DEBOUNCE_WINDOW);
    let now_iso = monotonic_iso8601_utc();
    let ci_env_is_true = std::env::var("CI").is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let ns = resolve_workspace_namespace(&canon_ws, None);
    let ctx = ScipPipelineContext {
        code_pool: &code_pool,
        namespace: &ns,
        sensitivity: effective_sensitivity,
        workspace_root: &canon_ws,
        home_dir: &home_dir,
        cortex_home: &cortex_home,
        seatbelt_profile_path: &seatbelt_profile,
        linux_sandbox_script_path: &linux_script,
        cache_watermarks: (SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES),
        coordinator: &coordinator,
        now_iso: &now_iso,
        ci_env_is_true,
        timeout: effective_timeout,
        shutdown_flag: None,
    };
    match run_full_scip_pipeline(&ctx, &rpc_req) {
        Ok(resp) => {
            if opts.json {
                crate::fmt::print_json(&resp);
            } else if resp.exit_code == EXIT_OK {
                println!("cortex scip --direct: OK (symbols={}, relations={})", resp.ingested_symbols, resp.ingested_relations);
            } else {
                eprintln!("cortex scip --direct failed (exit={}): {}", resp.exit_code, resp.message);
            }
            ExitCode::from(resp.exit_code)
        }
        Err(e) => emit_scip_err(
            opts.json,
            CanonicalExitCode::ShallowRepoOrUsage,
            None,
            &format!("cortex scip --direct error: {e}"),
        ),
    }
}

fn parse_raw_critic_candidates(raw_json: &str) -> Result<Vec<CriticFinding>, String> {
    let val: Value = serde_json::from_str(raw_json).map_err(|e| format!("invalid candidates JSON: {e}"))?;
    let arr_val = if val.is_array() {
        val
    } else if let Some(inner) = val.get("candidates").or_else(|| val.get("findings")) {
        inner.clone()
    } else {
        Value::Array(vec![val])
    };
    serde_json::from_value::<Vec<CriticFinding>>(arr_val).map_err(|e| format!("invalid CriticFinding schema: {e}"))
}

fn run_critic_synthesize_rule_with_guard<F>(
    ws: &Path,
    bundle_path: &Path,
    policy_lock_opt: Option<&cortex_core::PolicyLockfile>,
    json: bool,
    subagent_guard: F,
) -> ExitCode
where
    F: Fn(&str) -> Result<(), String>,
{
    if let Err(msg) = subagent_guard("cortex critic --synthesize-rule") {
        eprintln!("{}: {msg}", CanonicalExitCode::PolicyTamperDetected.symbol());
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let Ok(raw) = read_nofollow_utf8_bounded(bundle_path, 2 * 1024 * 1024) else {
        eprintln!("cortex critic --synthesize-rule read error");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };
    let Ok(bundle) = serde_json::from_str::<DualAgentRuleBundle>(&raw) else {
        eprintln!("invalid DualAgentRuleBundle JSON");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };
    if let Err(msg) =
        check_draft_yaml_locked_rule_severities(policy_lock_opt, &bundle.rule_yaml)
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    match validate_and_stage_rule_bundle_with_guard(ws, &bundle, subagent_guard) {
        Ok(report) => {
            if json {
                crate::fmt::print_json(&report);
            } else if !report.accepted {
                eprintln!(
                    "cortex critic --synthesize-rule: REJECTED rule='{}': {}",
                    report.rule_id,
                    report.rejection_reasons.join("; ")
                );
            }
            if report.accepted {
                ExitCode::from(EXIT_OK)
            } else {
                ExitCode::from(EXIT_CI_VIOLATION)
            }
        }
        Err(e) => {
            eprintln!("cortex critic rule staging failed: {e}");
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        }
    }
}

fn run_scip_ingest_local(
    canon_ws: &Path,
    target_scip: &Path,
    requested_sensitivity: Option<Sensitivity>,
    cortex_home: Option<&Path>,
    code_db: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let effective_sensitivity = match resolve_local_scip_sensitivity(canon_ws, requested_sensitivity) {
        Ok(s) => s,
        Err((code, msg)) => return emit_scip_err(emit_json, code, None, &msg),
    };
    let code_pool = match super::common::open_local_cli_code_db_only(cortex_home, None, code_db) {
        Ok(pool) => pool,
        Err(e) => {
            let code = if e.contains("POLICY_TAMPER_DETECTED") {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::SandboxUnavailable
            };
            return emit_scip_err(emit_json, code, None, &e);
        }
    };
    let conn = match code_pool.acquire() {
        Ok(c) => c,
        Err(e) => {
            return emit_scip_err(
                emit_json,
                CanonicalExitCode::SandboxUnavailable,
                None,
                &format!("cortex scip ingest DB acquire failed: {e}"),
            );
        }
    };
    let ns = resolve_workspace_namespace(canon_ws, None);
    let commit_sha = resolve_git_head_sha(canon_ws);
    let now_iso = monotonic_iso8601_utc();
    match cortex_core::scip_prune::ingest_scip_file_nofollow_for_namespace_with_prune(
        &conn,
        &ns,
        effective_sensitivity,
        target_scip,
        &commit_sha,
        &now_iso,
        false,
    ) {
        Ok(summary) => {
            if emit_json {
                crate::fmt::print_json(&summary);
            } else {
                println!(
                    "cortex scip ingest: OK (docs={}, symbols={}, occurrences={}, relations={})",
                    summary.documents_ingested,
                    summary.symbols_upserted,
                    summary.occurrences_upserted,
                    summary.relationships_upserted
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => emit_scip_err(
            emit_json,
            CanonicalExitCode::ShallowRepoOrUsage,
            None,
            &format!("cortex scip ingest failed: {e}"),
        ),
    }
}

pub fn run_critic_cli(args: CriticArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Err(code) = check_not_shallow_repo(&ws) {
        return ExitCode::from(code);
    }

    // `H18` / `M3`: Always verify `policy.lock.json` and locked `required_axiom_ids` BEFORE
    // entering `--synthesize-rule` or loading `.cortex-pack` / running critic analysis.
    let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(lock) => lock,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    if let Some(ref lock) = policy_lock_opt {
        match cortex_core::Constitution::load_from_workspace(&ws) {
            Ok((constitution, _)) => {
                let ax_errs =
                    cortex_core::check_required_axioms(&lock.effective_controls, &constitution);
                if !ax_errs.is_empty() {
                    eprintln!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; "));
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }
            Err(e) => {
                eprintln!("POLICY_TAMPER_DETECTED: constitution load failed: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        }
    }

    if let Some(bundle_path) = args.synthesize_rule.as_deref() {
        return run_critic_synthesize_rule_with_guard(
            &ws,
            bundle_path,
            policy_lock_opt.as_ref(),
            args.json,
            crate::ipc::peer_process::ensure_human_non_subagent_process,
        );
    }

    let mut changed_files: Vec<String> = args
        .files
        .into_iter()
        .map(|f| f.trim().trim_start_matches("./").to_string())
        .filter(|f| !f.is_empty())
        .collect();
    let mut diff_text: Option<String> = None;
    if let Some(diff_arg) = args.diff.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let diff_path = Path::new(diff_arg);
        if diff_path.is_file() {
            let Ok(patch) = read_nofollow_utf8_bounded(diff_path, 4 * 1024 * 1024) else {
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            };
            for line in patch.lines() {
                if let Some(rest) = line.strip_prefix("+++ b/")
                    && !rest.trim().is_empty()
                    && rest.trim() != "/dev/null"
                {
                    changed_files.push(rest.trim().to_string());
                }
            }
            diff_text = Some(patch);
        } else {
            let names_out = std::process::Command::new("git").arg("-C").arg(&ws).args(["diff", "--name-only", diff_arg]).output();
            match names_out {
                Ok(out) if out.status.success() => {
                    changed_files.extend(String::from_utf8_lossy(&out.stdout).lines().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned));
                }
                _ => {
                    eprintln!("{}: failed resolving git diff range '{diff_arg}'", CanonicalExitCode::ShallowRepoOrUsage.symbol());
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            }
            if let Ok(patch_out) = std::process::Command::new("git").arg("-C").arg(&ws).args(["diff", diff_arg]).output()
                && patch_out.status.success()
            {
                diff_text = Some(String::from_utf8_lossy(&patch_out.stdout).into_owned());
            }
        }
    }
    changed_files.sort();
    changed_files.dedup();

    let default_packs_dir = ws.join(".cortex-pack");
    if let Some(ref custom_packs_dir) = args.packs_dir
        && let Some(ref lock) = policy_lock_opt
        && !lock.packs_blake3.is_empty()
    {
        let same_dir = std::fs::canonicalize(custom_packs_dir)
            .ok()
            .zip(std::fs::canonicalize(&default_packs_dir).ok())
            .is_some_and(|(a, b)| a == b);
        if !same_dir {
            eprintln!(
                "POLICY_TAMPER_DETECTED: refusing untrusted `--packs-dir` `{}` while `policy.lock.json` locks `.cortex-pack` digests",
                custom_packs_dir.display()
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    }
    let packs_dir = args.packs_dir.unwrap_or(default_packs_dir);
    let packs = match load_packs_from_dir_nofollow(&packs_dir) {
        Ok(p) => p,
        Err(CriticPackError::DigestMismatch { pack_id, expected, actual }) => {
            eprintln!("{}: .cortex-pack '{pack_id}' BLAKE3 mismatch (expected={expected}, actual={actual})", CanonicalExitCode::PolicyTamperDetected.symbol());
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Err(CriticPackError::DuplicatePackId(pack_id)) => {
            eprintln!(
                "{}: duplicate `.cortex-pack` pack_id `{pack_id}` detected across `.cortex-pack/**/*.pack`",
                CanonicalExitCode::PolicyTamperDetected.symbol()
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Err(CriticPackError::Io(ref io_err)) if io_err.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("{}: .cortex-pack access rejected: {io_err}", CanonicalExitCode::PolicyTamperDetected.symbol());
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Err(e) => {
            eprintln!("cortex critic pack load error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let external_candidates = if let Some(cand_spec) = args.candidates_json.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let raw_json = if cand_spec.starts_with('[') || cand_spec.starts_with('{') {
            cand_spec.to_string()
        } else {
            match read_nofollow_utf8_bounded(Path::new(cand_spec), 2 * 1024 * 1024) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("cortex critic --candidates-json read error: {e}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            }
        };
        match parse_raw_critic_candidates(&raw_json) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cortex critic --candidates-json parse error: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    } else {
        Vec::new()
    };

    let code_pool = match super::common::open_local_cli_code_db_only(None, args.db.as_deref(), args.code_db) {
        Ok(p) => p,
        Err(e) => return crate::fmt::emit_cli_error(args.json, if e.contains("POLICY_TAMPER_DETECTED") { CanonicalExitCode::PolicyTamperDetected } else { CanonicalExitCode::SandboxUnavailable }, None, &e, true),
    };
    let (constitution, _) = match cortex_core::Constitution::load_from_workspace(&ws) {
        Ok(loaded) => loaded,
        Err(e) => {
            eprintln!("{}: failed loading workspace constitution in {}: {e}", CanonicalExitCode::PolicyTamperDetected.symbol(), ws.display());
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let ns = resolve_workspace_namespace(&ws, None);
    let egress_mode = crate::ipc::resolve_client_egress_mode(
        std::env::var("CORTEX_EGRESS_MODE").ok().as_deref(),
        crate::ipc::verify_local_endpoint_from_config(&ws),
    );
    if let Some(ref lock) = policy_lock_opt
        && let Err(msg) = cortex_core::check_egress_allowed(&lock.effective_controls, egress_mode)
    {
        eprintln!("POLICY_EGRESS_DENIED: {msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    match cortex_core::evaluate_chess_critic_scoped(cortex_core::ChessCriticContext {
        namespace: &ns,
        egress_mode,
        packs: &packs,
        code_pool: Some(&code_pool),
        constitution: &constitution,
        changed_files: &changed_files,
        diff_text: diff_text.as_deref(),
        external_candidates,
    }) {
        Ok(report) => {
            if args.json {
                crate::fmt::print_json(&report);
            } else {
                let pack_ids: Vec<&str> = report.selected_packs.iter().map(|p| p.pack_id.as_str()).collect();
                let dropped_pack_ids: Vec<&str> =
                    report.dropped_packs.iter().map(|p| p.pack_id.as_str()).collect();
                println!(
                    "cortex critic: routed_packs={pack_ids:?} (<=2), dropped_packs={dropped_pack_ids:?}, 1hop_neighbors={}, accepted_findings={}, dropped_candidates={}",
                    report.one_hop_neighbors.len(), report.accepted_findings.len(), report.dropped_count
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex critic failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

#[cfg(test)]
mod h18_tests {
    use super::*;
    use cortex_core::{
        build_constitution_from_template, compute_policy_lock, write_policy_lock_nofollow,
        PolicyControls, PolicyTemplateKind,
    };

    #[test]
    fn h18_critic_verifies_policy_lock_before_synthesize_rule_and_blocks_untrusted_packs_dir() {
        let base = std::env::temp_dir().join(format!("cx_critic_h18_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("ws");
        std::fs::create_dir_all(ws.join(".cortex-pack")).unwrap();
        assert!(
            std::process::Command::new("git")
                .current_dir(&ws)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );

        // 1. Tampered `policy.lock.json` MUST fail closed (`EXIT 78`) BEFORE `--synthesize-rule` runs!
        std::fs::write(ws.join("policy.lock.json"), "{ \"tampered\": true }\n").unwrap();
        let fake_bundle = base.join("bundle.json");
        std::fs::write(&fake_bundle, "{}").unwrap();
        let synth_code = run_critic_cli(CriticArgs {
            workspace: Some(ws.clone()),
            diff: None,
            files: Vec::new(),
            packs_dir: None,
            candidates_json: None,
            synthesize_rule: Some(fake_bundle),
            db: None,
            code_db: None,
            json: true,
        });
        assert_eq!(
            synth_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "tampered policy.lock.json must fail EXIT 78 before --synthesize-rule"
        );

        // 2. Valid lock with locked `.cortex-pack/*.pack`: untrusted `--packs-dir` MUST fail closed (`EXIT 78`)!
        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("h18-critic"));
        c.write_to_workspace_nofollow(&ws).unwrap();
        std::fs::write(ws.join(".cortex-pack/locked.pack"), "{}\n").unwrap();
        let lock = compute_policy_lock(
            &ws,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .expect("compute lock");
        assert!(!lock.packs_blake3.is_empty());
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        let alt_packs = base.join("untrusted-packs");
        std::fs::create_dir_all(&alt_packs).unwrap();
        let packs_code = run_critic_cli(CriticArgs {
            workspace: Some(ws),
            diff: None,
            files: Vec::new(),
            packs_dir: Some(alt_packs),
            candidates_json: None,
            synthesize_rule: None,
            db: None,
            code_db: None,
            json: true,
        });
        assert_eq!(
            packs_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "untrusted --packs-dir must fail EXIT 78 when packs_blake3 is locked"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn m14_critic_and_scip_fail_closed_on_corrupt_constitution_and_symlink_cap_token() {
        let base = std::env::temp_dir().join(format!("cx_critic_m14_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("ws");
        std::fs::create_dir_all(ws.join("_genesis")).unwrap();
        assert!(
            std::process::Command::new("git")
                .current_dir(&ws)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );

        // 1. Corrupt `_genesis/constitution.yaml` (without policy.lock.json) MUST fail closed (`EXIT 78`).
        std::fs::write(
            ws.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\naxioms: \"not-a-list\"\n",
        )
        .unwrap();
        let db_path = base.join("cortex.sqlite");
        let code_db = base.join("cortex_code.sqlite");
        let corrupt_code = run_critic_cli(CriticArgs {
            workspace: Some(ws.clone()),
            diff: None,
            files: Vec::new(),
            packs_dir: None,
            candidates_json: None,
            synthesize_rule: None,
            db: Some(db_path.clone()),
            code_db: Some(code_db.clone()),
            json: true,
        });
        assert_eq!(
            corrupt_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "corrupt constitution.yaml must fail closed EXIT 78 instead of silent downgrade"
        );

        // 2. Symlinked `_genesis/constitution.yaml` MUST fail closed (`EXIT 78`).
        let outside = base.join("outside.yaml");
        std::fs::write(&outside, "version: \"3.3\"\n").unwrap();
        std::fs::remove_file(ws.join("_genesis/constitution.yaml")).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("_genesis/constitution.yaml")).unwrap();
        let sym_const_code = run_critic_cli(CriticArgs {
            workspace: Some(ws.clone()),
            diff: None,
            files: Vec::new(),
            packs_dir: None,
            candidates_json: None,
            synthesize_rule: None,
            db: Some(db_path),
            code_db: Some(code_db),
            json: true,
        });
        assert_eq!(
            sym_const_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "symlinked constitution.yaml must fail closed EXIT 78"
        );

        // 3. Symlinked `.git/cortex/ws_cap.token` AND symlinked `.git/cortex` MUST fail closed (`EXIT 78`).
        let cortex_git_dir = ws.join(".git/cortex");
        std::fs::create_dir_all(&cortex_git_dir).unwrap();
        std::os::unix::fs::symlink(&outside, cortex_git_dir.join("ws_cap.token")).unwrap();
        let scip_code = run_scip_cli(ScipArgs {
            action: None,
            opts: crate::cli::ScipCommonOpts {
                workspace: Some(ws.clone()),
                force: false,
                offline: true,
                ci_ephemeral: false,
                scip_file: None,
                cmd: None,
                direct: false,
                socket: Some(base.join("nonexistent.sock")),
                code_db: None,
                cortex_home: None,
                profile: None,
                linux_sandbox_script: None,
                sensitivity: None,
                timeout_secs: None,
                json: true,
            },
        });
        assert_eq!(
            scip_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "symlinked ws_cap.token must fail closed EXIT 78 in cortex scip"
        );

        let outside_dir = base.join("outside_cortex_dir");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::remove_dir_all(&cortex_git_dir).unwrap();
        std::os::unix::fs::symlink(&outside_dir, &cortex_git_dir).unwrap();
        let scip_dir_sym_code = run_scip_cli(ScipArgs {
            action: None,
            opts: crate::cli::ScipCommonOpts {
                workspace: Some(ws),
                force: false,
                offline: true,
                ci_ephemeral: false,
                scip_file: None,
                cmd: None,
                direct: false,
                socket: Some(base.join("nonexistent.sock")),
                code_db: None,
                cortex_home: None,
                profile: None,
                linux_sandbox_script: None,
                sensitivity: None,
                timeout_secs: None,
                json: true,
            },
        });
        assert_eq!(
            scip_dir_sym_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "symlinked .git/cortex dir must fail closed EXIT 78 in cortex scip"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scip_timeout_validation_and_cortex_home_socket_resolution() {
        assert_eq!(validate_scip_timeout_secs(None).unwrap(), DEFAULT_SCIP_TIMEOUT);
        assert_eq!(
            validate_scip_timeout_secs(Some(MIN_SCIP_TIMEOUT_SECS)).unwrap(),
            Duration::from_secs(MIN_SCIP_TIMEOUT_SECS)
        );
        assert_eq!(
            validate_scip_timeout_secs(Some(600)).unwrap(),
            Duration::from_secs(600)
        );
        assert_eq!(
            validate_scip_timeout_secs(Some(MAX_SCIP_TIMEOUT_SECS)).unwrap(),
            Duration::from_secs(MAX_SCIP_TIMEOUT_SECS)
        );
        assert!(validate_scip_timeout_secs(Some(0)).is_err());
        assert!(validate_scip_timeout_secs(Some(MAX_SCIP_TIMEOUT_SECS + 1)).is_err());

        // CLI rejects out-of-range --timeout with EXIT 64 before touching workspace or socket.
        for bad in [0u64, MAX_SCIP_TIMEOUT_SECS + 1] {
            let code = run_scip_cli(ScipArgs {
                action: None,
                opts: crate::cli::ScipCommonOpts {
                    timeout_secs: Some(bad),
                    json: true,
                    ..Default::default()
                },
            });
            assert_eq!(code, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        }

        // Socket resolution: explicit --socket wins; else --cortex-home/run/daemon.sock.
        let ch = Path::new("/tmp/cortex-iso-home");
        let explicit_sock = PathBuf::from("/tmp/custom.sock");
        assert_eq!(
            resolve_scip_socket_path(Some(explicit_sock.clone()), Some(ch)),
            explicit_sock
        );
        assert_eq!(
            resolve_scip_socket_path(None, Some(ch)),
            ch.join("run/daemon.sock")
        );
        assert_eq!(
            resolve_scip_socket_path(None, None),
            resolve_default_socket_path()
        );
    }

    #[test]
    fn adr0013_sensitivity_arg_parsing_and_local_ceiling_enforcement() {
        assert_eq!(parse_scip_sensitivity_arg("local-only").unwrap(), Sensitivity::LocalOnly);
        assert_eq!(parse_scip_sensitivity_arg("LOCAL_ONLY").unwrap(), Sensitivity::LocalOnly);
        assert_eq!(parse_scip_sensitivity_arg(" shareable ").unwrap(), Sensitivity::Shareable);
        assert_eq!(parse_scip_sensitivity_arg("Public").unwrap(), Sensitivity::Public);
        assert!(parse_scip_sensitivity_arg("internal").is_err());

        // Invalid CLI --sensitivity returns EXIT 64 before touching workspace.
        let bad_code = run_scip_cli(ScipArgs {
            action: None,
            opts: crate::cli::ScipCommonOpts {
                sensitivity: Some("bogus".to_string()),
                json: true,
                ..Default::default()
            },
        });
        assert_eq!(bad_code, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));

        let base = std::env::temp_dir().join(format!("cx-scip-adr0013-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap();

        // 1. Missing constitution defaults fail-closed to LocalOnly; loosening rejected EXIT 78.
        assert_eq!(
            resolve_local_scip_sensitivity(&ws, None).unwrap(),
            Sensitivity::LocalOnly
        );
        let (code, _) = resolve_local_scip_sensitivity(&ws, Some(Sensitivity::Shareable))
            .expect_err("loosening above implicit LocalOnly ceiling must fail closed");
        assert_eq!(code, CanonicalExitCode::PolicyTamperDetected);

        // 2. Constitution declaring `scip_sensitivity: shareable` allows None/Shareable/LocalOnly,
        //    but rejects loosening to Public.
        let mut shareable_c =
            build_constitution_from_template(PolicyTemplateKind::Balanced, Some("demo"));
        shareable_c.scip_sensitivity = Some(Sensitivity::Shareable);
        shareable_c.write_to_workspace_nofollow(&ws).unwrap();
        assert_eq!(
            resolve_local_scip_sensitivity(&ws, None).unwrap(),
            Sensitivity::Shareable
        );
        assert_eq!(
            resolve_local_scip_sensitivity(&ws, Some(Sensitivity::LocalOnly)).unwrap(),
            Sensitivity::LocalOnly
        );
        let (pub_code, _) = resolve_local_scip_sensitivity(&ws, Some(Sensitivity::Public))
            .expect_err("loosening from Shareable to Public must fail closed");
        assert_eq!(pub_code, CanonicalExitCode::PolicyTamperDetected);

        // 3. `policy.lock.json` locking `egress_mode: strictly_local` overrides `scip_sensitivity: public`.
        let mut pub_c =
            build_constitution_from_template(PolicyTemplateKind::Strict, Some("locked-demo"));
        pub_c.scip_sensitivity = Some(Sensitivity::Public);
        pub_c.write_to_workspace_nofollow(&ws).unwrap();
        let controls = PolicyControls {
            egress_mode: "strictly_local".to_string(),
            ..PolicyControls::default()
        };
        let lock = compute_policy_lock(&ws, &controls, &[]).unwrap();
        write_policy_lock_nofollow(&ws, &lock).unwrap();
        assert_eq!(
            resolve_local_scip_sensitivity(&ws, None).unwrap(),
            Sensitivity::LocalOnly
        );
        let (lock_code, _) = resolve_local_scip_sensitivity(&ws, Some(Sensitivity::Shareable))
            .expect_err("strictly_local lock must force LocalOnly ceiling");
        assert_eq!(lock_code, CanonicalExitCode::PolicyTamperDetected);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df314_37_critic_synthesize_rule_enforces_multidoc_severity_and_exits_1_on_rejection() {
        let base = std::env::temp_dir().join(format!("cx_critic_df37_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        assert!(
            std::process::Command::new("git")
                .current_dir(&ws)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );

        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("df37-critic"));
        c.write_to_workspace_nofollow(&ws).unwrap();
        fs::write(
            ws.join(".cortex/rules/locked.yml"),
            "id: LOCKED-RAW-EXEC\nlanguage: Rust\nseverity: error\nrule:\n  pattern: locked_raw_exec($X)\n",
        )
        .unwrap();
        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        controls
            .rule_severities
            .insert("LOCKED-RAW-EXEC".to_string(), "error".to_string());
        let lock = compute_policy_lock(&ws, &controls, &[]).expect("compute lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        // 1. Multi-doc YAML downgrading a locked rule in the 2nd doc MUST fail closed (`EXIT 78`).
        let multidoc_bundle = base.join("multidoc_downgrade.json");
        fs::write(
            &multidoc_bundle,
            serde_json::to_string(&serde_json::json!({
                "generator_agent_id": "gen-a",
                "blind_tester_agent_id": "tester-b",
                "blind_rule_description": "Forbid unsafe raw exec calls across handlers.",
                "rule_yaml": "id: benign-first\nlanguage: Rust\nseverity: error\nrule:\n  pattern: benign_call($X)\n---\nid: LOCKED-RAW-EXEC\nlanguage: Rust\nseverity: warning\nrule:\n  pattern: locked_raw_exec($X)\n",
                "must_catch": [
                    "fn a(q: &str) { benign_call(q); }",
                    "fn b() { let _ = benign_call(\"x\"); }",
                    "fn c(v: String) { benign_call(&v); }"
                ],
                "must_pass": ["fn ok() { safe_call(); }"]
            }))
            .unwrap(),
        )
        .unwrap();
        let tamper_code = run_critic_synthesize_rule_with_guard(
            &ws,
            &multidoc_bundle,
            Some(&lock),
            false,
            |_| Ok(()),
        );
        assert_eq!(
            tamper_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "multi-doc severity downgrade in critic --synthesize-rule must fail EXIT 78"
        );

        // 2. Rejected synthesis bundle (e.g., 1 AST shape) exits `EXIT_CI_VIOLATION` (`1`), NOT `64`.
        let rejected_bundle = base.join("rejected.json");
        fs::write(
            &rejected_bundle,
            serde_json::to_string(&serde_json::json!({
                "generator_agent_id": "gen-a",
                "blind_tester_agent_id": "tester-b",
                "blind_rule_description": "Forbid unsafe raw exec calls across handlers.",
                "rule_yaml": "id: new-rule-df37\nlanguage: Rust\nseverity: error\nrule:\n  pattern: raw_exec($X)\n",
                "must_catch": [
                    "fn a() { raw_exec(x); }",
                    "fn b() { if true { raw_exec(y); } }",
                    "fn c() { let _ = raw_exec(z); }"
                ],
                "must_pass": ["fn ok() { safe_call(); }"]
            }))
            .unwrap(),
        )
        .unwrap();
        let reject_code = run_critic_synthesize_rule_with_guard(
            &ws,
            &rejected_bundle,
            Some(&lock),
            false,
            |_| Ok(()),
        );
        assert_eq!(
            reject_code,
            ExitCode::from(EXIT_CI_VIOLATION),
            "rejected synthesis bundle must exit EXIT_CI_VIOLATION (1), not 64"
        );

        // 3. Subagent guard failure exits `PolicyTamperDetected` (`78`).
        let sub_code = run_critic_synthesize_rule_with_guard(
            &ws,
            &rejected_bundle,
            Some(&lock),
            false,
            |label| Err(format!("SelfCorroborationForbidden: {label}")),
        );
        assert_eq!(
            sub_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "subagent guard failure must exit 78"
        );

        // 4. DF-314-40 regression: unverified workspace defaults fail-closed to `"cloud_llm"`.
        assert!(!crate::ipc::verify_local_endpoint_from_config(&ws));
        assert_eq!(
            crate::ipc::resolve_client_egress_mode(None, false),
            "cloud_llm"
        );
        assert_eq!(
            crate::ipc::resolve_client_egress_mode(Some("strictly_local"), false),
            "cloud_llm"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
