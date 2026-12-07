//! CLI handlers for `cortex rules pack` read-only commands (`list`, `verify`) and public
//! re-exports for `install`, `uninstall`, and `sign` (`ADR-0004`, `ADR-0022`, `ADR-0025`).

#![forbid(unsafe_code)]

use super::common::resolve_workspace_or_cwd;
use super::pack_cmd_ops::{
    emit_pack_parse_error, emit_pack_tamper, emit_pack_usage,
    load_workspace_policy_and_maintainers, read_pack_manifest_raw_nofollow,
};
use crate::exit_codes::{EXIT_CI_VIOLATION, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::rule_packs::{
    RulePackError, builtin_rule_pack_summaries, get_builtin_rule_pack, is_valid_builtin_pack_slug,
    list_installed_pack_receipts_nofollow, verify_rule_pack_str_with_policy,
    verify_rule_pack_with_policy,
};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

pub use super::pack_cmd_install::{
    PackInstallCliRequest, run_rules_pack_install_cli, run_rules_pack_install_cli_impl,
    run_rules_pack_install_cli_with_force, run_rules_pack_install_cli_with_options,
    run_rules_pack_install_cli_with_origin,
};
pub use super::pack_cmd_lifecycle::{run_rules_pack_sign_cli, run_rules_pack_uninstall_cli};

/// Stateless (`StatelessZeroDb`) lister for curated built-in starter packs and/or installed packs.
pub fn run_rules_pack_list_cli(
    workspace_opt: Option<PathBuf>,
    show_builtin: bool,
    show_installed: bool,
    emit_json: bool,
) -> ExitCode {
    const LABEL: &str = "cortex rules pack list";
    let include_builtin = show_builtin || !show_installed;
    let include_installed = show_installed || !show_builtin;

    let builtins = if include_builtin {
        builtin_rule_pack_summaries()
    } else {
        Vec::new()
    };

    let installed = if include_installed {
        let ws = match resolve_workspace_or_cwd(workspace_opt) {
            Ok(w) => w,
            Err(e) => return emit_pack_usage(LABEL, &e, emit_json),
        };
        match list_installed_pack_receipts_nofollow(&ws) {
            Ok(receipts) => receipts,
            Err(RulePackError::Tamper(msg)) => return emit_pack_tamper(LABEL, &msg, emit_json),
            Err(other) => return emit_pack_usage(LABEL, &other.to_string(), emit_json),
        }
    } else {
        Vec::new()
    };

    if emit_json {
        println!(
            "{}",
            json!({
                "ok": true,
                "builtin": builtins,
                "installed": installed,
            })
        );
    } else {
        if include_builtin {
            println!("Built-in starter packs ({}):", builtins.len());
            for item in &builtins {
                let tag_suffix = if item.tags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", item.tags.join(", "))
                };
                println!(
                    "  - {} v{} (schema={}, rules={}, adrs={}, critic_packs={}){}: {}",
                    item.pack_id,
                    item.version,
                    item.schema_version,
                    item.rules_count,
                    item.adrs_count,
                    item.critic_packs_count,
                    tag_suffix,
                    item.description
                );
            }
        }
        if include_installed {
            println!("Installed rule packs ({}):", installed.len());
            if installed.is_empty() {
                println!("  (none)");
            } else {
                for rec in &installed {
                    println!(
                        "  - {} v{} (source={}, schema={}, rules={}, adrs={}, critic_packs={}, status={})",
                        rec.pack_id,
                        rec.version,
                        rec.source_kind,
                        rec.schema_version,
                        rec.installed_rules.len(),
                        rec.installed_adrs.len(),
                        rec.installed_critic_packs.len(),
                        rec.epistemic_status
                    );
                }
            }
        }
    }
    ExitCode::from(EXIT_OK)
}

/// Stateless (`StatelessZeroDb`) verifier supporting either `<PACK>` (with raw-key v1.0 smuggling
/// rejection) or `--builtin <ID>` (`ADR-0025`).
pub fn run_rules_pack_verify_cli(
    pack_path_opt: Option<PathBuf>,
    builtin_opt: Option<String>,
    workspace_opt: Option<PathBuf>,
    require_signature: bool,
    emit_json: bool,
) -> ExitCode {
    const LABEL: &str = "cortex rules pack verify";
    let (_ws, maintainers_opt, _policy_lock_opt) =
        match load_workspace_policy_and_maintainers(LABEL, workspace_opt, emit_json) {
            Ok(tuple) => tuple,
            Err(code) => return code,
        };
    let now_iso = monotonic_iso8601_utc();

    let report = match (pack_path_opt, builtin_opt) {
        (Some(pack_path), None) => {
            let raw = match read_pack_manifest_raw_nofollow(LABEL, &pack_path, emit_json) {
                Ok(text) => text,
                Err(code) => return code,
            };
            let source_hint = pack_path.display().to_string();
            match verify_rule_pack_str_with_policy(
                &raw,
                &source_hint,
                maintainers_opt.as_ref(),
                require_signature,
                &now_iso,
            ) {
                Ok(rep) => rep,
                Err(msg) => return emit_pack_parse_error(LABEL, &msg, emit_json),
            }
        }
        (None, Some(slug)) => {
            if !is_valid_builtin_pack_slug(&slug) {
                return emit_pack_usage(
                    LABEL,
                    &format!("invalid built-in pack slug `{slug}`"),
                    emit_json,
                );
            }
            let Some(pack) = get_builtin_rule_pack(&slug) else {
                return emit_pack_usage(
                    LABEL,
                    &format!(
                        "unknown built-in rule pack `{slug}`; run `cortex rules pack list --builtin` to list available packs"
                    ),
                    emit_json,
                );
            };
            verify_rule_pack_with_policy(&pack, None, false, &now_iso)
        }
        _ => {
            return emit_pack_usage(
                LABEL,
                "specify exactly one of `<PACK>` or `--builtin <ID>`",
                emit_json,
            );
        }
    };

    if emit_json {
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else if report.ok {
        println!(
            "{LABEL}: OK (`{}` v{}, schema={}, rules={}, adrs={}, critic_packs={})",
            report.pack_id,
            report.version,
            report.schema_version,
            report.rules_checked,
            report.adrs_checked,
            report.critic_packs_checked
        );
    } else {
        eprintln!(
            "{LABEL}: FAILED (`{}`): {}",
            report.pack_id,
            report.errors.join("; ")
        );
    }
    if report.ok {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_CI_VIOLATION)
    }
}

/// Backward-compatible verifier entrypoint for file-based packs.
pub fn run_rules_pack_verify_cli_impl(
    pack_path: PathBuf,
    workspace_opt: Option<PathBuf>,
    require_signature: bool,
    emit_json: bool,
) -> ExitCode {
    run_rules_pack_verify_cli(
        Some(pack_path),
        None,
        workspace_opt,
        require_signature,
        emit_json,
    )
}

#[cfg(test)]
mod h18_tests {
    use super::*;
    use crate::exit_codes::CanonicalExitCode;

    #[test]
    fn h18_rules_pack_verify_enforces_policy_lock_nofollow() {
        let base = std::env::temp_dir().join(format!("cx_pack_h18_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let pack_file = base.join("sample.pack.json");
        std::fs::write(&pack_file, "{}").unwrap();

        // Tampered `policy.lock.json` MUST fail closed (`EXIT 78`) in `rules pack verify`!
        std::fs::write(ws.join("policy.lock.json"), "{ \"tampered\": true }\n").unwrap();
        let code = run_rules_pack_verify_cli_impl(pack_file, Some(ws), false, true);
        assert_eq!(
            code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "H18: rules pack verify must fail closed EXIT 78 on tampered policy.lock.json"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
