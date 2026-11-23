//! CLI command implementations for `cortex relay serve`, `cortex sync push`, `cortex sync pull`,
//! and `cortex sync shred` (`P2` self-hosted relay + E2EE + DEK crypto-shredding).

#![forbid(unsafe_code)]

use super::common::{
    open_local_cli_engine, resolve_cortex_home_dir, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::current_euid;
use crate::relay::{
    RelayClient, RelayServerConfig, ShredNoticeRequest, start_relay_server,
    validate_relay_bind_addr,
};
use crate::runtime_init::build_tokio_runtime;
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::CORTEX_ORIGIN_TRACE_ENV;
use cortex_core::db::nodes::{get_node_by_uid, list_nodes_since_wal_seq};
use cortex_core::maintainers::MaintainersRegistry;
use cortex_core::relay_sync::{
    LOCAL_ONLY_EGRESS_FORBIDDEN, LocalDekKeyring, RELAY_ISOLATION_DENIED_ERR,
    apply_relay_event_to_engine, export_shareable_event_from_node,
};
use cortex_core::rule_packs::verify_no_symlink_chain;
use cortex_core::schema::Sensitivity;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const CORTEX_RELAY_TOKENS_ENV: &str = "CORTEX_RELAY_TOKENS";
pub const MAX_RELAY_TOKEN_FILE_BYTES: usize = 64 * 1024;

fn is_subagent_origin_present() -> bool {
    std::env::var_os(CORTEX_ORIGIN_TRACE_ENV).is_some_and(|v| !v.to_string_lossy().trim().is_empty())
}

fn resolve_relay_token(explicit: Option<String>) -> Option<String> {
    explicit
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("CORTEX_RELAY_TOKEN").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

fn resolve_keyring_path(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(|| resolve_cortex_home_dir().join("dek_keyring.json"))
}

fn fail_code(code: CanonicalExitCode, msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{msg}");
    ExitCode::from(code)
}

/// Parse `"project_id=token"` specifications into a per-project token map.
pub fn parse_project_token_specs(specs: &[String]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for raw in specs {
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("invalid token spec: contains forbidden control characters".to_string());
        }
        let Some((pid_raw, tok_raw)) = raw.split_once('=') else {
            return Err(format!("invalid --token spec `{raw}`; expected `project_id=token`"));
        };
        let (pid, tok) = (pid_raw.trim(), tok_raw.trim());
        if pid.is_empty() || tok.is_empty() {
            return Err(format!("invalid --token spec `{raw}`; project_id and token must be non-empty"));
        }
        map.entry(pid.to_string()).or_default().push(tok.to_string());
    }
    Ok(map)
}

/// Parse `CORTEX_RELAY_TOKENS` environment specs (newline-, comma-, or semicolon-separated `project_id=secret`).
pub fn parse_project_tokens_env(raw: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let specs: Vec<String> = raw
        .split(['\n', '\r', ',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect();
    parse_project_token_specs(&specs)
}

/// Load a `0600` regular non-symlink token file via `O_NOFOLLOW | O_NONBLOCK` (`#68`).
pub fn load_project_token_file_0600_nofollow(path: &Path) -> Result<BTreeMap<String, Vec<String>>, String> {
    verify_no_symlink_chain(path)?;
    let sym = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat relay token file `{}`: {e}", path.display()))?;
    if sym.file_type().is_symlink() || !sym.file_type().is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: relay token file `{}` must be a regular non-symlink file",
            path.display()
        ));
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: cannot open relay token file safely: {e}"))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("metadata failed on `{}`: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("POLICY_TAMPER_DETECTED: `{}` is not a regular file", path.display()));
    }
    if meta.uid() != current_euid() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: relay token file `{}` is not owned by current user",
            path.display()
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: relay token file `{}` permissions must be 0600 (no group/other access)",
            path.display()
        ));
    }
    if meta.len() > MAX_RELAY_TOKEN_FILE_BYTES as u64 {
        return Err(format!(
            "relay token file `{}` exceeds {MAX_RELAY_TOKEN_FILE_BYTES} B limit",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut f)
        .take((MAX_RELAY_TOKEN_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read relay token file failed: {e}"))?;
    if buf.len() > MAX_RELAY_TOKEN_FILE_BYTES {
        return Err(format!(
            "relay token file `{}` read exceeded {MAX_RELAY_TOKEN_FILE_BYTES} B limit",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|e| format!("relay token file `{}` is not valid UTF-8: {e}", path.display()))?;
    let specs: Vec<String> = text
        .lines()
        .map(|l| l.trim_end_matches('\r').trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect();
    parse_project_token_specs(&specs)
}

/// Merge project tokens from `--token-file`, `CORTEX_RELAY_TOKENS`, and deprecated `--token` argv.
pub fn resolve_relay_serve_tokens(
    cli_tokens: &[String],
    token_file: Option<&Path>,
    env_tokens: Option<&str>,
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut merged: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut extend = |src: BTreeMap<String, Vec<String>>| {
        for (pid, toks) in src {
            merged.entry(pid).or_default().extend(toks);
        }
    };
    if let Some(tf) = token_file {
        extend(load_project_token_file_0600_nofollow(tf)?);
    }
    if let Some(raw_env) = env_tokens.map(str::trim).filter(|s| !s.is_empty()) {
        extend(parse_project_tokens_env(raw_env)?);
    }
    if !cli_tokens.is_empty() {
        extend(parse_project_token_specs(cli_tokens)?);
    }
    Ok(merged)
}

#[allow(clippy::too_many_arguments)]
pub fn run_relay_serve_cli_impl(
    host: String,
    port: u16,
    db_path_opt: Option<PathBuf>,
    allow_non_loopback: bool,
    token_specs: Vec<String>,
    token_file_opt: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    if !token_specs.is_empty() {
        eprintln!(
            "WARNING: `--token` CLI argument exposes secrets via process argv (`ps`) and is deprecated; \
             use `--token-file <0600-path>` or the `{CORTEX_RELAY_TOKENS_ENV}` environment variable instead."
        );
    }
    let env_tokens = std::env::var(CORTEX_RELAY_TOKENS_ENV).ok();
    let project_tokens = match resolve_relay_serve_tokens(
        &token_specs,
        token_file_opt.as_deref(),
        env_tokens.as_deref(),
    ) {
        Ok(m) => m,
        Err(e) if e.contains("POLICY_TAMPER_DETECTED") => {
            return fail_code(
                CanonicalExitCode::PolicyTamperDetected,
                format!("cortex relay serve error: {e}"),
            );
        }
        Err(e) => {
            return fail_code(
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("cortex relay serve error: {e}"),
            );
        }
    };
    if let Err(e) = validate_relay_bind_addr(&host, port, allow_non_loopback, &project_tokens) {
        return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex relay serve security error: {e}"));
    }
    let db_path = db_path_opt.unwrap_or_else(|| resolve_cortex_home_dir().join("relay.sqlite"));
    let rt = match build_tokio_runtime(2) {
        Ok(r) => r,
        Err(e) => return fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex relay serve runtime failed: {e}")),
    };
    let cfg = RelayServerConfig { host, port, db_path: db_path.clone(), project_tokens, allow_non_loopback };

    match rt.block_on(async move {
        let handle = start_relay_server(cfg).await?;
        if emit_json {
            println!("{}", json!({ "status": "listening", "bound_addr": handle.bound_addr.to_string(), "db_path": db_path.display().to_string() }));
        } else {
            println!("Cortex Relay listening on http://{} (db={})", handle.bound_addr, db_path.display());
        }
        let _ = tokio::signal::ctrl_c().await;
        handle.signal_shutdown();
        handle.wait().await;
        Ok::<(), String>(())
    }) {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(e) => fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex relay serve failed: {e}")),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync_push_cli_impl(
    relay_url: String,
    project_id: String,
    token_opt: Option<String>,
    workspace: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    keyring_opt: Option<PathBuf>,
    key_id_opt: Option<String>,
    uid_opt: Option<String>,
    emit_json: bool,
) -> ExitCode {
    if is_subagent_origin_present() {
        return fail_code(
            CanonicalExitCode::PolicyTamperDetected,
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is set; subagents cannot push relay sync events.",
        );
    }
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync push error: {e}")),
    };
    let ns = resolve_workspace_namespace(&ws, None);
    let engine = match open_local_cli_engine(db_opt) {
        Ok(eng) => eng,
        Err(e) => return fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex sync push open engine failed: {e}")),
    };
    let client = match RelayClient::new(relay_url, resolve_relay_token(token_opt)) {
        Ok(c) => c,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync push relay URL error: {e}")),
    };

    let clean_key_id = key_id_opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let dek_opt: Option<[u8; 32]> = if let Some(ref kid) = clean_key_id {
        let kp = resolve_keyring_path(keyring_opt);
        let mut kr = match LocalDekKeyring::load_nofollow(&kp) {
            Ok(k) => k,
            Err(e) => return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync push keyring load failed: {e}")),
        };
        match kr.get_dek(kid) {
            Some(k) => Some(k),
            None => match kr.generate_csprng_dek(kid.clone()) {
                Ok(k) => {
                    if let Err(e) = kr.save_0600_nofollow(&kp) {
                        return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync push keyring save failed: {e}"));
                    }
                    Some(k)
                }
                Err(e) => return fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex sync push DEK generation failed: {e}")),
            },
        }
    } else {
        None
    };

    let mut skipped_local_only = 0usize;
    let nodes = {
        let conn = match engine.cortex_pool().acquire() {
            Ok(c) => c,
            Err(e) => return fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex sync push DB acquire failed: {e}")),
        };
        if let Some(ref target_uid) = uid_opt {
            match get_node_by_uid(&conn, target_uid) {
                Ok(Some(rec)) => {
                    if rec.namespace != ns {
                        return fail_code(
                            CanonicalExitCode::PolicyTamperDetected,
                            format!(
                                "{RELAY_ISOLATION_DENIED_ERR}: node `{target_uid}` belongs to namespace `{}`, not `{ns}`",
                                rec.namespace
                            ),
                        );
                    }
                    if rec.sensitivity == Sensitivity::LocalOnly {
                        return fail_code(
                            CanonicalExitCode::PolicyTamperDetected,
                            format!(
                                "{LOCAL_ONLY_EGRESS_FORBIDDEN}: node `{target_uid}` has sensitivity=local_only"
                            ),
                        );
                    }
                    vec![rec]
                }
                Ok(None) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync push: node `{target_uid}` not found")),
                Err(e) => return fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex sync push lookup failed: {e}")),
            }
        } else {
            match list_nodes_since_wal_seq(&conn, 0) {
                Ok(all) => all
                    .into_iter()
                    .filter(|n| n.namespace == ns)
                    .filter(|n| if n.sensitivity == Sensitivity::LocalOnly { skipped_local_only += 1; false } else { true })
                    .collect(),
                Err(e) => return fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex sync push list nodes failed: {e}")),
            }
        }
    };

    let now_iso = monotonic_iso8601_utc();
    let (mut pushed, mut duplicates, mut results) = (0usize, 0usize, Vec::new());
    for node in &nodes {
        let event = match export_shareable_event_from_node(&project_id, node, dek_opt.as_ref(), clean_key_id.as_deref(), &now_iso) {
            Ok(ev) => ev,
            Err(e) => return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync push export rejected: {e}")),
        };
        match client.push_event(&project_id, &event) {
            Ok(resp) => {
                if resp.duplicate { duplicates += 1; } else { pushed += 1; }
                results.push(resp);
            }
            Err(e) => return fail_code(CanonicalExitCode::IpcProtocolError, format!("cortex sync push failed for `{}`: {e}", node.uid)),
        }
    }
    if emit_json {
        println!("{}", json!({ "project_id": project_id, "namespace": ns, "pushed": pushed, "duplicates": duplicates, "skipped_local_only": skipped_local_only, "events": results }));
    } else {
        println!("cortex sync push ({project_id}): pushed={pushed}, duplicates={duplicates}, skipped_local_only={skipped_local_only}");
    }
    ExitCode::from(EXIT_OK)
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync_pull_cli_impl(
    relay_url: String,
    project_id: String,
    token_opt: Option<String>,
    workspace: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    keyring_opt: Option<PathBuf>,
    since_seq: i64,
    limit: usize,
    emit_json: bool,
) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync pull error: {e}")),
    };
    let ns = resolve_workspace_namespace(&ws, None);
    let engine = match open_local_cli_engine(db_opt) {
        Ok(eng) => eng,
        Err(e) => return fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex sync pull open engine failed: {e}")),
    };
    let client = match RelayClient::new(relay_url, resolve_relay_token(token_opt)) {
        Ok(c) => c,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync pull relay URL error: {e}")),
    };
    let maintainers_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(reg) => reg,
        Err(e) => return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync pull maintainers.toml error: {e}")),
    };
    let keyring = match LocalDekKeyring::load_nofollow(&resolve_keyring_path(keyring_opt)) {
        Ok(k) => k,
        Err(e) => return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync pull keyring load failed: {e}")),
    };
    let pulled = match client.pull_events(&project_id, since_seq, limit) {
        Ok(r) => r,
        Err(e) => return fail_code(CanonicalExitCode::IpcProtocolError, format!("cortex sync pull request failed: {e}")),
    };

    let (mut applied, mut errors) = (Vec::new(), Vec::new());
    for stored in &pulled.events {
        match apply_relay_event_to_engine(&engine, &project_id, &stored.event, Some(&keyring), maintainers_opt.as_ref(), &ns) {
            Ok(outcome) => applied.push(json!({ "relay_seq": stored.relay_seq, "event_id": stored.event.event_id, "uid": stored.event.uid, "outcome": outcome })),
            Err(err) => errors.push(json!({ "relay_seq": stored.relay_seq, "event_id": stored.event.event_id, "uid": stored.event.uid, "error": err })),
        }
    }
    let _ = engine.persist_snapshot();
    if emit_json {
        println!("{}", json!({ "project_id": project_id, "namespace": ns, "pulled": pulled.events.len(), "next_since": pulled.next_since, "applied": applied, "errors": errors }));
    } else {
        println!("cortex sync pull ({project_id}): pulled={}, applied={}, errors={}, next_since={}", pulled.events.len(), applied.len(), errors.len(), pulled.next_since);
    }
    ExitCode::from(EXIT_OK)
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync_shred_cli_impl(
    relay_url: String,
    project_id: String,
    token_opt: Option<String>,
    workspace: Option<PathBuf>,
    keyring_opt: Option<PathBuf>,
    key_id: String,
    uid: String,
    emit_json: bool,
) -> ExitCode {
    if is_subagent_origin_present() {
        return fail_code(
            CanonicalExitCode::PolicyTamperDetected,
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is set; subagents cannot shred DEKs.",
        );
    }
    if let Err(e) = resolve_workspace_or_cwd(workspace) {
        return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync shred workspace error: {e}"));
    }
    let kp = resolve_keyring_path(keyring_opt);
    let mut kr = match LocalDekKeyring::load_nofollow(&kp) {
        Ok(k) => k,
        Err(e) => return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync shred keyring load failed: {e}")),
    };
    let shredded_local = kr.shred_dek(&key_id);
    if shredded_local {
        if let Err(e) = kr.save_0600_nofollow(&kp) {
            return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync shred keyring save failed: {e}"));
        }
    }
    let client = match RelayClient::new(relay_url, resolve_relay_token(token_opt)) {
        Ok(c) => c,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync shred relay URL error: {e}")),
    };
    let req = ShredNoticeRequest {
        uid,
        key_id,
        rev_seq: None,
        event_id: None,
        created_at: Some(monotonic_iso8601_utc()),
        signatures: Vec::new(),
    };
    match client.send_shred_notice(&project_id, &req) {
        Ok(resp) => {
            if emit_json {
                println!("{}", json!({ "shredded_local_dek": shredded_local, "relay": resp }));
            } else {
                println!("cortex sync shred ({project_id}): uid={} key_id={} local_dek_removed={} relay_seq={}", resp.uid, resp.key_id, shredded_local, resp.relay_seq);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => fail_code(CanonicalExitCode::IpcProtocolError, format!("cortex sync shred relay request failed: {e}")),
    }
}
