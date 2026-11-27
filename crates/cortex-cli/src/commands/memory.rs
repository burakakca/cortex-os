//! Memory ingestion (`ingest-hook`) and verified transcript watermark synchronization.

#![forbid(unsafe_code)]

use super::common::{
    open_local_cli_engine, resolve_home_dir_opt, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::cli::IngestHookArgs;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::hook_agy::{
    extract_transcript_utterances, open_verified_antigravity_transcript,
    read_bounded_transcript_delta,
};
use crate::hook_gemini::open_verified_gemini_transcript;
use crate::ipc::{
    resolve_default_socket_path, ClientConnectOptions, IngestTranscriptRequest, IpcClient,
};
use crate::runtime_init::build_tokio_runtime;
use crate::serve::monotonic_iso8601_utc;
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use cortex_core::{IngestOrigin, Sensitivity, UGateRoute};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

pub fn sync_verified_transcript_turn(
    workspace: &Path,
    home_dir: &Path,
    transcript_path: &Path,
    conversation_id: &str,
    explicit_socket: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    origin_trace_id: Option<String>,
) -> Result<(usize, u64), String> {
    let agy_file_opt = match open_verified_antigravity_transcript(transcript_path, home_dir) {
        Ok(f) => Some(f),
        Err(agy_err) => match open_verified_gemini_transcript(transcript_path, home_dir) {
            Ok(_f) => None,
            Err(gem_err) => {
                return Err(format!(
                    "transcript verification failed (agy: {agy_err}; gemini: {gem_err})"
                ));
            }
        },
    };

    if explicit_db.is_none() {
        let sock = explicit_socket.unwrap_or_else(resolve_default_socket_path);
        if let Ok(rt) = build_tokio_runtime(1) {
            let local_endpoint_verified = crate::ipc::verify_local_endpoint_from_config(workspace);
            let locked_strictly_local = cortex_core::verify_policy_lock_nofollow(workspace)
                .ok()
                .flatten()
                .is_some_and(|lock| {
                    lock.effective_controls
                        .egress_mode
                        .trim()
                        .eq_ignore_ascii_case("strictly_local")
                });
            let env_egress = std::env::var("CORTEX_EGRESS_MODE").ok();
            let effective_egress = if local_endpoint_verified
                && (locked_strictly_local
                    || env_egress
                        .as_deref()
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("strictly_local")))
            {
                "strictly_local"
            } else {
                crate::ipc::resolve_client_egress_mode(
                    env_egress.as_deref(),
                    local_endpoint_verified,
                )
            };
            let opts = ClientConnectOptions {
                socket_path: sock,
                workspace_dir: workspace.to_path_buf(),
                requested_egress_mode: Some(effective_egress.to_string()),
                local_endpoint_verified,
                origin_trace_id: origin_trace_id.clone(),
                timeout: Duration::from_secs(2),
            };
            let req = IngestTranscriptRequest {
                conversation_id: conversation_id.to_string(),
                transcript_path: transcript_path.to_string_lossy().into_owned(),
                delta_text: String::new(),
                new_byte_offset: 0,
                content_prefix_blake3: String::new(),
                namespace: None,
            };
            let ipc_outcome = rt.block_on(async move {
                let mut client =
                    IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
                Ok::<_, std::io::Error>(client.ingest_transcript(req).await)
            });
            match ipc_outcome {
                Ok(Ok(resp)) => return Ok((resp.accepted_count, resp.watermarked_offset)),
                Ok(Err(rpc_err)) => return Err(rpc_err.to_string()),
                Err(_daemon_offline) => {}
            }
        }
    }

    let engine = open_local_cli_engine(explicit_db)?;
    let ns = resolve_workspace_namespace(workspace, None);
    let now_iso = monotonic_iso8601_utc();

    let Some(mut file) = agy_file_opt else {
        let sid_opt = Some(conversation_id).filter(|s| !s.trim().is_empty());
        let (delta, outcomes) = engine
            .ingest_gemini_transcript_incremental(
                transcript_path,
                Some(home_dir),
                sid_opt,
                &ns,
                Sensitivity::LocalOnly,
                origin_trace_id.as_deref(),
                &now_iso,
            )
            .map_err(|e| format!("Gemini transcript incremental ingest failed: {e}"))?;
        let accepted = outcomes
            .iter()
            .filter(|o| !matches!(o.route, UGateRoute::DropNoise | UGateRoute::DropTentative))
            .count();
        let _ = engine.persist_snapshot();
        return Ok((accepted, delta.next_watermark));
    };

    let saved_offset = {
        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("acquire failed: {e}"))?;
        cortex_core::db::get_transcript_watermark(&conn, conversation_id, &ns)
            .map_err(|e| format!("watermark lookup failed: {e}"))?
            .unwrap_or(0)
            .max(0) as u64
    };

    let (delta_text, next_offset) = read_bounded_transcript_delta(&mut file, saved_offset)
        .map_err(|e| format!("bounded transcript read failed: {e}"))?;

    let mut accepted = 0usize;
    for utt in extract_transcript_utterances(&delta_text) {
        let outcomes = engine
            .ingest_ugate_text_block(
                &ns,
                &utt,
                None,
                IngestOrigin::AutoIngestHook,
                Sensitivity::LocalOnly,
                origin_trace_id.as_deref(),
                &now_iso,
            )
            .map_err(|e| format!("U-Gate ingest failed: {e}"))?;
        accepted += outcomes
            .iter()
            .filter(|o| !matches!(o.route, UGateRoute::DropNoise | UGateRoute::DropTentative))
            .count();
    }

    {
        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("acquire failed: {e}"))?;
        cortex_core::db::upsert_transcript_watermark(
            &conn,
            conversation_id,
            &ns,
            &transcript_path.to_string_lossy(),
            next_offset as i64,
            &now_iso,
        )
        .map_err(|e| format!("watermark update failed: {e}"))?;
    }
    let _ = engine.persist_snapshot();
    Ok((accepted, next_offset))
}

pub fn run_ingest_hook_cli(args: IngestHookArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    if let Some(tp) = args.transcript.as_deref() {
        let Some(home) = resolve_home_dir_opt() else {
            eprintln!("HOME environment variable is required for verified transcript ingestion");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        let conv_id = args
            .conversation_id
            .as_deref()
            .unwrap_or("cli-ingest-session");
        return match sync_verified_transcript_turn(
            &ws,
            &home,
            tp,
            conv_id,
            args.socket,
            args.db,
            args.origin_trace_id,
        ) {
            Ok((accepted, offset)) => {
                if args.json {
                    println!(
                        "{}",
                        json!({ "mode": "transcript", "accepted": accepted, "watermarked_offset": offset })
                    );
                } else {
                    println!("cortex ingest-hook: synced transcript (accepted={accepted}, offset={offset})");
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("cortex ingest-hook transcript error: {e}");
                ExitCode::from(
                    crate::commands::scip_eval::classify_runtime_artifact_exit_code(
                        &e,
                        CanonicalExitCode::PolicyTamperDetected,
                    ),
                )
            }
        };
    }

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(
                crate::commands::scip_eval::classify_runtime_artifact_exit_code(
                    &e,
                    CanonicalExitCode::SandboxUnavailable,
                ),
            );
        }
    };
    if let Err(e) = engine.reload_constitution_from_workspace(&ws) {
        eprintln!(
            "{}: failed loading workspace constitution in {}: {e}",
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            ws.display()
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let ns = resolve_workspace_namespace(&ws, None);
    let now_iso = monotonic_iso8601_utc();

    if let Some(md_path) = args.md.as_deref() {
        let target = if md_path.is_absolute() {
            md_path.to_path_buf()
        } else {
            ws.join(md_path)
        };
        return match engine.sync_markdown_file(&target, &ns, &now_iso) {
            Ok(res) => {
                let _ = engine.persist_snapshot();
                if args.json {
                    println!(
                        "{}",
                        json!({
                            "mode": "markdown_readonly",
                            "uid": res.node.uid,
                            "epistemic_status": res.node.epistemic_status.as_str(),
                            "downgraded_from_unapproved_claim": res.downgraded_to_provisional
                        })
                    );
                } else {
                    println!(
                        "cortex ingest-hook: synced {} -> {} (downgraded={})",
                        target.display(),
                        res.node.epistemic_status.as_str(),
                        res.downgraded_to_provisional
                    );
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("cortex ingest-hook markdown sync failed: {e}");
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        };
    }

    if let Some(text) = args.text.as_deref() {
        return match engine.ingest_ugate_text_block(
            &ns,
            text,
            Some(&args.lang),
            IngestOrigin::AutoIngestHook,
            Sensitivity::LocalOnly,
            args.origin_trace_id.as_deref(),
            &now_iso,
        ) {
            Ok(outcomes) => {
                let _ = engine.persist_snapshot();
                if args.json {
                    println!("{}", serde_json::to_string(&outcomes).unwrap_or_default());
                } else {
                    println!("cortex ingest-hook: processed {} proposition(s)", outcomes.len());
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("cortex ingest-hook text failed: {e}");
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        };
    }

    eprintln!("cortex ingest-hook requires one of `--text`, `--md`, or `--transcript`");
    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
}

#[cfg(test)]
mod m14_tests {
    use super::*;
    use std::fs;

    #[test]
    fn m14_ingest_hook_fails_closed_on_corrupt_or_symlinked_constitution() {
        let base = std::env::temp_dir().join(format!("cx_memory_m14_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        let db_path = base.join("cortex.sqlite");

        // 1. Corrupt `_genesis/constitution.yaml` must fail closed (`EXIT 78`).
        fs::write(
            ws.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\naxioms: \"invalid\"\n",
        )
        .unwrap();
        let corrupt_code = run_ingest_hook_cli(IngestHookArgs {
            workspace: Some(ws.clone()),
            db: Some(db_path.clone()),
            socket: None,
            text: Some("All services must enforce timeouts.".to_string()),
            lang: "en".to_string(),
            md: None,
            transcript: None,
            conversation_id: None,
            origin_trace_id: None,
            json: true,
        });
        assert_eq!(
            corrupt_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "corrupt constitution.yaml must fail closed EXIT 78 in ingest-hook"
        );

        // 2. Symlinked `_genesis/constitution.yaml` must fail closed (`EXIT 78`).
        let outside = base.join("outside.yaml");
        fs::write(&outside, "version: \"3.3\"\n").unwrap();
        fs::remove_file(ws.join("_genesis/constitution.yaml")).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("_genesis/constitution.yaml")).unwrap();
        let sym_code = run_ingest_hook_cli(IngestHookArgs {
            workspace: Some(ws),
            db: Some(db_path),
            socket: None,
            text: Some("All services must enforce timeouts.".to_string()),
            lang: "en".to_string(),
            md: None,
            transcript: None,
            conversation_id: None,
            origin_trace_id: None,
            json: true,
        });
        assert_eq!(
            sym_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "symlinked constitution.yaml must fail closed EXIT 78 in ingest-hook"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
