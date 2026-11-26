//! `cortex scip` (`index` / `ingest`) and `cortex critic` (`3-Hop` Chess Critic) CLI handlers.

#![forbid(unsafe_code)]

use super::common::{
    check_not_shallow_repo, open_local_cli_engine_with_code_db, read_nofollow_utf8_bounded,
    resolve_cortex_home_dir, resolve_home_dir_opt, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::cli::{CriticArgs, ScipArgs, ScipSubcommand};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::{resolve_default_socket_path, ClientConnectOptions, IpcClient, RunScipRequest};
use crate::rule_synth_gate::{validate_and_stage_rule_bundle, DualAgentRuleBundle};
use crate::runtime_init::build_tokio_runtime;
use crate::scip_runner::{
    materialize_trusted_sandbox_assets, resolve_git_head_sha, run_full_scip_pipeline,
    verify_scip_regular_file_within_root, ScipPipelineContext, WorkspaceScipCoordinator,
    DEFAULT_DEBOUNCE_WINDOW, DEFAULT_SCIP_TIMEOUT,
};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::ipc_auth::{
    ensure_ws_cap_token, resolve_cortex_git_token_path, validate_scip_relative_path,
};
use cortex_core::{
    load_packs_from_dir_nofollow, CriticFinding, CriticPackError, SCIP_CACHE_HIGH_WATERMARK_BYTES,
    SCIP_CACHE_TARGET_BYTES,
};
use serde_json::Value;
use std::fs;
use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

pub fn run_scip_cli(args: ScipArgs) -> ExitCode {
    let (is_ingest_only, opts) = match args.action {
        Some(ScipSubcommand::Index(o)) => (false, o),
        Some(ScipSubcommand::Ingest(o)) => (true, o),
        None => (false, args.opts),
    };
    let ws = match resolve_workspace_or_cwd(opts.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Err(code) = check_not_shallow_repo(&ws) {
        return ExitCode::from(code);
    }
    let canon_ws = match fs::canonicalize(&ws) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed canonicalizing workspace {}: {e}", ws.display());
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    if is_ingest_only {
        let Some(scip_file) = opts.scip_file.as_deref() else {
            eprintln!("cortex scip ingest requires `--scip-file <path>`");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        let raw_scip = if scip_file.is_absolute() { scip_file.to_path_buf() } else { canon_ws.join(scip_file) };
        let target_scip = match verify_scip_regular_file_within_root(&raw_scip, &canon_ws) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("{}: cortex scip ingest rejected '{}': {e}", CanonicalExitCode::PolicyTamperDetected.symbol(), raw_scip.display());
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            Err(e) => {
                eprintln!("cortex scip ingest failed: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        let engine = match open_local_cli_engine_with_code_db(None, opts.code_db) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let ns = resolve_workspace_namespace(&canon_ws, None);
        let commit_sha = resolve_git_head_sha(&canon_ws);
        let now_iso = monotonic_iso8601_utc();
        return match engine.ingest_scip_file_for_namespace(
            &ns,
            cortex_core::Sensitivity::LocalOnly,
            &target_scip,
            &commit_sha,
            &now_iso,
        ) {
            Ok(summary) => {
                if opts.json {
                    if let Ok(s) = serde_json::to_string_pretty(&summary) {
                        println!("{s}");
                    }
                } else {
                    println!(
                        "cortex scip ingest: OK (docs={}, symbols={}, occurrences={}, relations={})",
                        summary.documents_ingested, summary.symbols_upserted, summary.occurrences_upserted, summary.relationships_upserted
                    );
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("cortex scip ingest failed: {e}");
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        };
    }

    let scip_relative_path = if let Some(sf) = opts.scip_file.as_deref() {
        let rel_str = if sf.is_absolute() {
            match sf.strip_prefix(&canon_ws) {
                Ok(rel) => rel.to_string_lossy().into_owned(),
                Err(_) => {
                    eprintln!("cortex scip: --scip-file {} must reside inside workspace {}", sf.display(), canon_ws.display());
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            }
        } else {
            sf.to_string_lossy().into_owned()
        };
        if let Err(e) = validate_scip_relative_path(&rel_str) {
            eprintln!("cortex scip: invalid relative path '{rel_str}': {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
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
    };

    if !opts.direct {
        let _ = ensure_ws_cap_token(&canon_ws);
        let Ok(rt) = build_tokio_runtime(2) else {
            eprintln!("failed building tokio runtime");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        };
        let connect_opts = ClientConnectOptions {
            socket_path: opts.socket.unwrap_or_else(resolve_default_socket_path),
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
                    if let Ok(s) = serde_json::to_string_pretty(&resp) {
                        println!("{s}");
                    }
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
                eprintln!("cortex scip UDS broker error: {e}");
                if e.kind() == io::ErrorKind::PermissionDenied {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::IpcProtocolError)
                }
            }
        };
    }

    let Some(home_dir) = resolve_home_dir_opt() else {
        eprintln!("HOME environment variable is required for direct SCIP sandbox execution");
        return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
    };
    let cortex_home = opts.cortex_home.unwrap_or_else(resolve_cortex_home_dir);
    let engine = match open_local_cli_engine_with_code_db(None, opts.code_db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let (seatbelt_profile, linux_script) = match (opts.profile, opts.linux_sandbox_script) {
        (Some(sb), Some(lx)) => (sb, lx),
        (sb_opt, lx_opt) => match materialize_trusted_sandbox_assets(&cortex_home) {
            Ok((tsb, tlx)) => (sb_opt.unwrap_or(tsb), lx_opt.unwrap_or(tlx)),
            Err(e) => {
                eprintln!("{}: failed materializing trusted sandbox assets in {}: {e}", CanonicalExitCode::PolicyTamperDetected.symbol(), cortex_home.display());
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        },
    };
    let coordinator = WorkspaceScipCoordinator::new(DEFAULT_DEBOUNCE_WINDOW);
    let now_iso = monotonic_iso8601_utc();
    let ci_env_is_true = std::env::var("CI").is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let ns = resolve_workspace_namespace(&canon_ws, None);
    let ctx = ScipPipelineContext {
        engine: &engine,
        namespace: &ns,
        sensitivity: cortex_core::Sensitivity::LocalOnly,
        workspace_root: &canon_ws,
        home_dir: &home_dir,
        cortex_home: &cortex_home,
        seatbelt_profile_path: &seatbelt_profile,
        linux_sandbox_script_path: &linux_script,
        cache_watermarks: (SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES),
        coordinator: &coordinator,
        now_iso: &now_iso,
        ci_env_is_true,
        timeout: DEFAULT_SCIP_TIMEOUT,
    };
    match run_full_scip_pipeline(&ctx, &rpc_req) {
        Ok(resp) => {
            if opts.json {
                if let Ok(s) = serde_json::to_string_pretty(&resp) {
                    println!("{s}");
                }
            } else if resp.exit_code == EXIT_OK {
                println!("cortex scip --direct: OK (symbols={}, relations={})", resp.ingested_symbols, resp.ingested_relations);
            } else {
                eprintln!("cortex scip --direct failed (exit={}): {}", resp.exit_code, resp.message);
            }
            ExitCode::from(resp.exit_code)
        }
        Err(e) => {
            eprintln!("cortex scip --direct error: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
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
    if let Some(bundle_path) = args.synthesize_rule.as_deref() {
        if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process(
            "cortex critic --synthesize-rule",
        ) {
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
        return match validate_and_stage_rule_bundle(&ws, &bundle) {
            Ok(report) => {
                if args.json && let Ok(s) = serde_json::to_string_pretty(&report) {
                    println!("{s}");
                }
                if report.accepted { ExitCode::from(EXIT_OK) } else { ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage) }
            }
            Err(e) => {
                eprintln!("cortex critic rule staging failed: {e}");
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            }
        };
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

    let packs_dir = args.packs_dir.unwrap_or_else(|| ws.join(".cortex-pack"));
    let packs = match load_packs_from_dir_nofollow(&packs_dir) {
        Ok(p) => p,
        Err(CriticPackError::DigestMismatch { pack_id, expected, actual }) => {
            eprintln!("{}: .cortex-pack '{pack_id}' BLAKE3 mismatch (expected={expected}, actual={actual})", CanonicalExitCode::PolicyTamperDetected.symbol());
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

    if let Err(msg) = cortex_core::verify_policy_lock_nofollow(&ws) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let Ok(engine) = open_local_cli_engine_with_code_db(args.db, args.code_db) else {
        return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
    };
    let _ = engine.reload_constitution_from_workspace(&ws);
    let ns = resolve_workspace_namespace(&ws, None);
    match engine.run_chess_critic_for_namespace(
        &ns,
        &packs,
        &changed_files,
        diff_text.as_deref(),
        external_candidates,
    ) {
        Ok(report) => {
            if args.json {
                if let Ok(s) = serde_json::to_string_pretty(&report) {
                    println!("{s}");
                }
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
