//! CLI command implementations for `cortex relay serve`, `cortex sync push`, `cortex sync pull`,
//! and `cortex sync shred` (`P2` self-hosted relay + E2EE + DEK crypto-shredding).

#![forbid(unsafe_code)]

use super::common::{
    open_local_cli_engine, resolve_cortex_home_dir, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::current_euid;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::relay::{
    RelayClient, RelayServerConfig, ShredNoticeRequest, start_relay_server,
    validate_relay_bind_addr,
};
use crate::runtime_init::build_tokio_runtime;
use crate::serve::monotonic_iso8601_utc;
use cortex_core::db::nodes::list_nodes_since_wal_seq;
use cortex_core::maintainers::MaintainersRegistry;
use cortex_core::relay_sync::{
    build_redacted_tombstone_event, export_shareable_event_from_node, sign_relay_event_ssh_keygen,
    sign_relay_event_veto_ssh_keygen, verify_relay_event_signatures_partitioned, LocalDekKeyring,
    LOCAL_ONLY_EGRESS_FORBIDDEN, RELAY_ISOLATION_DENIED_ERR,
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

/// Optional cryptographic signing parameters for `cortex sync push` / `cortex sync shred` (`ADR-0004`).
#[derive(Debug, Clone, Default)]
pub struct RelaySigningOptions {
    pub signer: Option<String>,
    pub sign_key: Option<PathBuf>,
    /// When `true`, signs a domain-separated `cortex-adr-veto-v1` veto signature instead of an approval.
    pub veto: bool,
}

fn reject_sync_if_subagent(cmd_label: &str) -> Option<ExitCode> {
    if let Err(msg) = ensure_human_non_subagent_process(cmd_label) {
        return Some(fail_code(CanonicalExitCode::PolicyTamperDetected, msg));
    }
    None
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
            crate::fmt::print_json(&json!({ "status": "listening", "bound_addr": handle.bound_addr.to_string(), "db_path": db_path.display().to_string() }));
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
    run_sync_push_cli_with_signing(
        relay_url,
        project_id,
        token_opt,
        workspace,
        db_opt,
        keyring_opt,
        key_id_opt,
        uid_opt,
        emit_json,
        RelaySigningOptions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync_push_cli_with_signing(
    relay_url: String,
    project_id: String,
    token_opt: Option<String>,
    workspace: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    keyring_opt: Option<PathBuf>,
    key_id_opt: Option<String>,
    uid_opt: Option<String>,
    emit_json: bool,
    signing: RelaySigningOptions,
) -> ExitCode {
    if let Some(code) = reject_sync_if_subagent("cortex sync push") {
        return code;
    }
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync push error: {e}")),
    };
    let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(lock) => lock,
        Err(msg) => return fail_code(CanonicalExitCode::PolicyTamperDetected, msg),
    };
    if let Some(ref lock) = policy_lock_opt {
        let effective_egress = if crate::ipc::is_strict_loopback_http_url(&relay_url) {
            "strictly_local"
        } else {
            "cloud_llm"
        };
        if let Err(msg) = cortex_core::check_egress_allowed(&lock.effective_controls, effective_egress) {
            return fail_code(
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_EGRESS_DENIED: {msg} (relay_url=`{relay_url}`)"),
            );
        }
    }
    let maintainers_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(reg) => reg,
        Err(e) => return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync push maintainers.toml error: {e}")),
    };
    let signing_pair: Option<(&str, &Path)> = match (
        signing.signer.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        signing.sign_key.as_deref(),
    ) {
        (Some(s), Some(k)) => {
            if maintainers_opt.is_none() {
                return fail_code(
                    CanonicalExitCode::PolicyTamperDetected,
                    "POLICY_TAMPER_DETECTED: relay signing requested without `_genesis/maintainers.toml`",
                );
            }
            Some((s, k))
        }
        (None, None) => {
            if signing.veto {
                return fail_code(
                    CanonicalExitCode::ShallowRepoOrUsage,
                    "cortex sync push: `--veto` requires `--signer <id>` and `--sign-key <path>`",
                );
            }
            None
        }
        _ => {
            return fail_code(
                CanonicalExitCode::ShallowRepoOrUsage,
                "cortex sync push: `--signer` and `--sign-key` must be provided together",
            );
        }
    };
    let ns = resolve_workspace_namespace(&ws, None);
    let db_handle = match super::common::open_local_cli_sqlite_only(db_opt) {
        Ok(h) => h,
        Err(e) => {
            let code = if e.contains("POLICY_TAMPER_DETECTED") { CanonicalExitCode::PolicyTamperDetected } else { CanonicalExitCode::SandboxUnavailable };
            return fail_code(code, format!("cortex sync push open DB failed: {e}"));
        }
    };
    let client = match RelayClient::new(relay_url, resolve_relay_token(token_opt)) {
        Ok(c) => c,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync push relay URL error: {e}")),
    };

    let clean_key_id = key_id_opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let dek_opt: Option<[u8; 32]> = match load_or_create_push_dek(clean_key_id.as_deref(), keyring_opt) {
        Ok(k) => k,
        Err((code, msg)) => return fail_code(code, msg),
    };

    let mut skipped_local_only = 0usize;
    let nodes = {
        let conn = match db_handle.pool.acquire() {
            Ok(c) => c,
            Err(e) => return fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex sync push DB acquire failed: {e}")),
        };
        if let Some(ref target_uid) = uid_opt {
            match cortex_core::db::get_node_by_namespace_and_uid(&conn, &ns, target_uid) {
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
                Ok(None) => {
                    if let Ok(Some(foreign)) = cortex_core::db::get_node_by_uid(&conn, target_uid) {
                        return fail_code(
                            CanonicalExitCode::PolicyTamperDetected,
                            format!(
                                "{RELAY_ISOLATION_DENIED_ERR}: node `{target_uid}` belongs to namespace `{}`, not `{ns}`",
                                foreign.namespace
                            ),
                        );
                    }
                    return fail_code(
                        CanonicalExitCode::ShallowRepoOrUsage,
                        format!("cortex sync push: node `{target_uid}` not found"),
                    );
                }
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
        let mut event = match export_shareable_event_from_node(&project_id, node, dek_opt.as_ref(), clean_key_id.as_deref(), &now_iso) {
            Ok(ev) => ev,
            Err(e) => return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync push export rejected: {e}")),
        };
        if let Some((signer_id, key_path)) = signing_pair {
            let sig_res = if signing.veto {
                sign_relay_event_veto_ssh_keygen(key_path, signer_id, &event)
            } else {
                sign_relay_event_ssh_keygen(key_path, signer_id, &event)
            };
            match sig_res {
                Ok(sig) => event.signatures.push(sig),
                Err(e) => {
                    return fail_code(
                        CanonicalExitCode::PolicyTamperDetected,
                        format!("cortex sync push signing failed for `{}`: {e}", node.uid),
                    );
                }
            }
        }
        match client.push_event(&project_id, &event) {
            Ok(resp) => {
                if resp.duplicate { duplicates += 1; } else { pushed += 1; }
                results.push(resp);
            }
            Err(e) => return fail_code(CanonicalExitCode::IpcProtocolError, format!("cortex sync push failed for `{}`: {e}", node.uid)),
        }
    }
    if emit_json {
        crate::fmt::print_json(&json!({ "project_id": project_id, "namespace": ns, "pushed": pushed, "duplicates": duplicates, "skipped_local_only": skipped_local_only, "events": results }));
    } else {
        println!("cortex sync push ({project_id}): pushed={pushed}, duplicates={duplicates}, skipped_local_only={skipped_local_only}");
    }
    ExitCode::from(EXIT_OK)
}

fn load_or_create_push_dek(
    key_id: Option<&str>,
    keyring_opt: Option<PathBuf>,
) -> Result<Option<[u8; 32]>, (CanonicalExitCode, String)> {
    let Some(kid) = key_id else {
        return Ok(None);
    };
    let kp = resolve_keyring_path(keyring_opt);
    let mut kr = LocalDekKeyring::load_nofollow(&kp).map_err(|e| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("cortex sync push keyring load failed: {e}"),
        )
    })?;
    if let Some(k) = kr.get_dek(kid) {
        return Ok(Some(k));
    }
    let k = kr.generate_csprng_dek(kid.to_string()).map_err(|e| {
        (
            CanonicalExitCode::SandboxUnavailable,
            format!("cortex sync push DEK generation failed: {e}"),
        )
    })?;
    kr.save_0600_nofollow(&kp).map_err(|e| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("cortex sync push keyring save failed: {e}"),
        )
    })?;
    Ok(Some(k))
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
    if let Some(code) = reject_sync_if_subagent("cortex sync pull") {
        return code;
    }
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync pull error: {e}")),
    };
    let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(lock) => lock,
        Err(msg) => return fail_code(CanonicalExitCode::PolicyTamperDetected, msg),
    };
    if let Some(ref lock) = policy_lock_opt {
        let effective_egress = if crate::ipc::is_strict_loopback_http_url(&relay_url) {
            "strictly_local"
        } else {
            "cloud_llm"
        };
        if let Err(msg) = cortex_core::check_egress_allowed(&lock.effective_controls, effective_egress) {
            return fail_code(
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_EGRESS_DENIED: {msg} (relay_url=`{relay_url}`)"),
            );
        }
    }
    let ns = resolve_workspace_namespace(&ws, None);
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
    if pulled.events.is_empty() {
        if emit_json {
            crate::fmt::print_json(&json!({
                "project_id": project_id,
                "namespace": ns,
                "pulled": 0,
                "next_since": pulled.next_since,
                "vetoed": 0,
                "applied": Vec::<serde_json::Value>::new(),
                "errors": Vec::<serde_json::Value>::new(),
            }));
        } else {
            println!(
                "cortex sync pull ({project_id}): pulled=0, applied=0, errors=0, next_since={}",
                pulled.next_since
            );
        }
        return ExitCode::from(EXIT_OK);
    }
    let engine = match open_local_cli_engine(db_opt) {
        Ok(eng) => eng,
        Err(e) => return fail_code(CanonicalExitCode::SandboxUnavailable, format!("cortex sync pull open engine failed: {e}")),
    };

    let trusted_now = monotonic_iso8601_utc();
    let policy_controls_opt = policy_lock_opt.as_ref().map(|l| &l.effective_controls);
    let (mut applied, mut errors) = (Vec::new(), Vec::new());
    let mut vetoed_count = 0usize;
    for stored in &pulled.events {
        let (verified_approvers, verified_vetoers) = maintainers_opt
            .as_ref()
            .map(|reg| verify_relay_event_signatures_partitioned(reg, &stored.event, &trusted_now))
            .unwrap_or_default();
        let has_veto = !verified_vetoers.is_empty();
        if has_veto {
            vetoed_count += 1;
        }
        match cortex_core::apply_relay_event_to_engine_at_with_policy(
            &engine,
            &project_id,
            &stored.event,
            Some(&keyring),
            maintainers_opt.as_ref(),
            policy_controls_opt,
            &ns,
            &trusted_now,
        ) {
            Ok(outcome) => applied.push(json!({
                "relay_seq": stored.relay_seq,
                "event_id": stored.event.event_id,
                "uid": stored.event.uid,
                "outcome": outcome,
                "vetoed": has_veto,
                "verified_approvers": verified_approvers,
                "verified_vetoers": verified_vetoers,
            })),
            Err(err) => errors.push(json!({
                "relay_seq": stored.relay_seq,
                "event_id": stored.event.event_id,
                "uid": stored.event.uid,
                "error": err,
            })),
        }
    }
    let _ = engine.persist_snapshot();
    if emit_json {
        crate::fmt::print_json(&json!({ "project_id": project_id, "namespace": ns, "pulled": pulled.events.len(), "next_since": pulled.next_since, "vetoed": vetoed_count, "applied": applied, "errors": errors }));
    } else if vetoed_count > 0 {
        println!("cortex sync pull ({project_id}): pulled={}, applied={}, vetoed={vetoed_count}, errors={}, next_since={}", pulled.events.len(), applied.len(), errors.len(), pulled.next_since);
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
    run_sync_shred_cli_with_signing(
        relay_url,
        project_id,
        token_opt,
        workspace,
        keyring_opt,
        key_id,
        uid,
        emit_json,
        RelaySigningOptions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync_shred_cli_with_signing(
    relay_url: String,
    project_id: String,
    token_opt: Option<String>,
    workspace: Option<PathBuf>,
    keyring_opt: Option<PathBuf>,
    key_id: String,
    uid: String,
    emit_json: bool,
    signing: RelaySigningOptions,
) -> ExitCode {
    if let Some(code) = reject_sync_if_subagent("cortex sync shred") {
        return code;
    }
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync shred workspace error: {e}")),
    };
    let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(lock) => lock,
        Err(msg) => return fail_code(CanonicalExitCode::PolicyTamperDetected, msg),
    };
    if let Some(ref lock) = policy_lock_opt {
        let effective_egress = if crate::ipc::is_strict_loopback_http_url(&relay_url) {
            "strictly_local"
        } else {
            "cloud_llm"
        };
        if let Err(msg) = cortex_core::check_egress_allowed(&lock.effective_controls, effective_egress) {
            return fail_code(
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_EGRESS_DENIED: {msg} (relay_url=`{relay_url}`)"),
            );
        }
    }
    let maintainers_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(reg) => reg,
        Err(e) => return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync shred maintainers.toml error: {e}")),
    };
    let signing_pair: Option<(&str, &Path)> = match (
        signing.signer.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        signing.sign_key.as_deref(),
    ) {
        (Some(s), Some(k)) => {
            if maintainers_opt.is_none() {
                return fail_code(
                    CanonicalExitCode::PolicyTamperDetected,
                    "POLICY_TAMPER_DETECTED: relay shred signing requested without `_genesis/maintainers.toml`",
                );
            }
            Some((s, k))
        }
        (None, None) => {
            if signing.veto {
                return fail_code(
                    CanonicalExitCode::ShallowRepoOrUsage,
                    "cortex sync shred: `--veto` requires `--signer <id>` and `--sign-key <path>`",
                );
            }
            None
        }
        _ => {
            return fail_code(
                CanonicalExitCode::ShallowRepoOrUsage,
                "cortex sync shred: `--signer` and `--sign-key` must be provided together",
            );
        }
    };
    let kp = resolve_keyring_path(keyring_opt);
    let mut kr = match LocalDekKeyring::load_nofollow(&kp) {
        Ok(k) => k,
        Err(e) => return fail_code(CanonicalExitCode::PolicyTamperDetected, format!("cortex sync shred keyring load failed: {e}")),
    };
    let client = match RelayClient::new(relay_url, resolve_relay_token(token_opt)) {
        Ok(c) => c,
        Err(e) => return fail_code(CanonicalExitCode::ShallowRepoOrUsage, format!("cortex sync shred relay URL error: {e}")),
    };
    let created_at = monotonic_iso8601_utc();
    let mut signatures = Vec::new();
    let mut event_id_opt = None;
    let rev_seq_opt = Some(1i64);
    if let Some((signer_id, key_path)) = signing_pair {
        let tombstone = build_redacted_tombstone_event(&project_id, &uid, 1, &key_id, &created_at);
        let sig_res = if signing.veto {
            sign_relay_event_veto_ssh_keygen(key_path, signer_id, &tombstone)
        } else {
            sign_relay_event_ssh_keygen(key_path, signer_id, &tombstone)
        };
        match sig_res {
            Ok(sig) => {
                event_id_opt = Some(tombstone.event_id);
                signatures.push(sig);
            }
            Err(e) => {
                return fail_code(
                    CanonicalExitCode::PolicyTamperDetected,
                    format!("cortex sync shred signing failed: {e}"),
                );
            }
        }
    }
    let req = ShredNoticeRequest {
        uid,
        key_id: key_id.clone(),
        rev_seq: rev_seq_opt,
        event_id: event_id_opt,
        created_at: Some(created_at),
        signatures,
    };
    // `L8`: Shred local DEK ONLY AFTER remote relay returns `200 OK` ACK so transient network
    // or auth errors never destroy the local DEK before remote shred propagation succeeds.
    match client.send_shred_notice(&project_id, &req) {
        Ok(resp) => {
            let shredded_local = kr.shred_dek(&key_id);
            if shredded_local
                && let Err(e) = kr.save_0600_nofollow(&kp)
            {
                return fail_code(
                    CanonicalExitCode::PolicyTamperDetected,
                    format!("cortex sync shred keyring save failed after relay ACK: {e}"),
                );
            }
            if emit_json {
                crate::fmt::print_json(&json!({ "shredded_local_dek": shredded_local, "relay": resp }));
            } else {
                println!("cortex sync shred ({project_id}): uid={} key_id={} local_dek_removed={} relay_seq={}", resp.uid, resp.key_id, shredded_local, resp.relay_seq);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => fail_code(CanonicalExitCode::IpcProtocolError, format!("cortex sync shred relay request failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::maintainers::create_private_sshsig_tmp_dir;
    use cortex_core::relay_sync::{
        apply_relay_event_to_engine_at_with_policy, RelayApplyOutcome,
    };
    use cortex_core::{CortexEngine, EpistemicStatus, NewNode, NodeType, Reversibility, StageStatus};
    use std::process::Command;

    fn gen_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(name);
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success());
        let pub_s = fs::read_to_string(kp.with_extension("pub"))
            .expect("read pub")
            .trim()
            .to_string();
        (kp, pub_s)
    }

    #[test]
    fn relay_cmd_enforces_signing_options_and_veto_signatures_quarantine_inbound_events() {
        let dir = create_private_sshsig_tmp_dir("cx_relay_cmd_veto").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(ws.join("_genesis")).expect("mkdir");
        let (priv_sec, pub_sec) = gen_ed25519(&dir, "alice_sec");
        let (priv_arch, pub_arch) = gen_ed25519(&dir, "bob_arch");
        let toml = format!(
            "version = \"1\"\n\
             quorum_two_way_door = 1\n\
             quorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice-sec\"\nname = \"Alice\"\nrole = \"security\"\npubkey = \"{pub_sec}\"\n\n\
             [[maintainers]]\nid = \"bob-arch\"\nname = \"Bob\"\nrole = \"architect\"\npubkey = \"{pub_arch}\"\n\n\
             [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nmin_quorum = 1\nveto_roles = [\"security\"]\n"
        );
        fs::write(ws.join("_genesis/maintainers.toml"), &toml).expect("write maintainers");
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse reg");

        // `--veto` without `--signer`/`--sign-key` fails closed with usage code.
        let rc_bad_veto = run_sync_push_cli_with_signing(
            "http://127.0.0.1:9".into(),
            "proj-test".into(),
            None,
            Some(ws.clone()),
            None,
            None,
            None,
            None,
            true,
            RelaySigningOptions {
                signer: None,
                sign_key: None,
                veto: true,
            },
        );
        assert_eq!(rc_bad_veto, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));

        // End-to-end: an event signed with bob-arch (approve) + alice-sec (veto) partitions cleanly
        // and quarantines to PROVISIONAL under `apply_relay_event_to_engine_at_with_policy`.
        let db_path = dir.join("relay_pull.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open");
        let node = engine
            .insert_node(&NewNode {
                uid: "ADR-RELAY-VETO".into(),
                namespace: "proj:src".into(),
                node_type: NodeType::Decision,
                title: "Auth token TTL".into(),
                body: "path_globs: [crates/auth/**]\nSet TTL to 30d.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-26T10:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2026-11-26T10:00:00Z".into(),
            })
            .expect("insert");
        let mut ev = export_shareable_event_from_node(
            "proj-test",
            &node,
            None,
            None,
            "2026-11-26T10:01:00Z",
        )
        .expect("export");
        ev.signatures
            .push(sign_relay_event_ssh_keygen(&priv_arch, "bob-arch", &ev).expect("sign approve"));
        ev.signatures
            .push(sign_relay_event_veto_ssh_keygen(&priv_sec, "alice-sec", &ev).expect("sign veto"));

        let now = "2026-11-26T12:00:00Z";
        let (approvers, vetoers) = verify_relay_event_signatures_partitioned(&reg, &ev, now);
        assert_eq!(approvers, vec!["bob-arch".to_string()]);
        assert_eq!(vetoers, vec!["alice-sec".to_string()]);

        let dst_db = dir.join("relay_dst.sqlite");
        let dst_engine = CortexEngine::open(&dst_db, None, None, None, 2).expect("open dst");
        let outcome = apply_relay_event_to_engine_at_with_policy(
            &dst_engine,
            "proj-test",
            &ev,
            None,
            Some(&reg),
            None,
            "proj:dst",
            now,
        )
        .expect("apply");
        assert_eq!(outcome, RelayApplyOutcome::QuarantinedProvisional);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h9_and_l8_relay_enforces_strictly_local_egress_and_preserves_dek_until_relay_ack() {
        use cortex_core::{
            compute_policy_lock, write_policy_lock_nofollow, PolicyControls, PolicyTemplateKind,
        };

        let dir = create_private_sshsig_tmp_dir("cx_relay_h9_l8").expect("tmp");
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).unwrap();

        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        controls.egress_mode = "strictly_local".to_string();
        let lock = compute_policy_lock(&ws, &controls, &[]).expect("lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        let keyring_path = dir.join("keyring.json");
        let mut kr = LocalDekKeyring::default();
        let orig_dek = kr.generate_csprng_dek("key-1".to_string()).expect("dek");
        kr.save_0600_nofollow(&keyring_path).expect("save keyring");

        // 1. `H9`: Non-loopback relay URL under `egress_mode = "strictly_local"` MUST fail closed (`EXIT 78`)
        //    on BOTH `sync push` AND `sync shred`!
        let push_code = run_sync_push_cli_impl(
            "https://relay.example.com".to_string(),
            "proj-1".to_string(),
            None,
            Some(ws.clone()),
            None,
            Some(keyring_path.clone()),
            Some("key-1".to_string()),
            None,
            true,
        );
        assert_eq!(
            push_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "H9: sync push must reject non-loopback relay under strictly_local"
        );

        let shred_blocked = run_sync_shred_cli_impl(
            "https://relay.example.com".to_string(),
            "proj-1".to_string(),
            None,
            Some(ws.clone()),
            Some(keyring_path.clone()),
            "key-1".to_string(),
            "ADR-1".to_string(),
            true,
        );
        assert_eq!(
            shred_blocked,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "H9: sync shred must reject non-loopback relay under strictly_local"
        );

        // 2. `L8`: Loopback relay that is unreachable/errors MUST NOT destroy the local DEK!
        let shred_failed = run_sync_shred_cli_impl(
            "http://127.0.0.1:1".to_string(),
            "proj-1".to_string(),
            None,
            Some(ws),
            Some(keyring_path.clone()),
            "key-1".to_string(),
            "ADR-1".to_string(),
            true,
        );
        assert_eq!(
            shred_failed,
            ExitCode::from(CanonicalExitCode::IpcProtocolError),
            "unreachable loopback relay must return IpcProtocolError"
        );
        let reloaded = LocalDekKeyring::load_nofollow(&keyring_path).expect("reload keyring");
        assert_eq!(
            reloaded.get_dek("key-1"),
            Some(orig_dek),
            "L8: local DEK MUST remain intact when remote relay does not return 200 OK ACK"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
