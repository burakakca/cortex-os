//! `cortex export-rule` and `cortex synthesize-rule` CLI handlers (`#36`).

#![forbid(unsafe_code)]

use super::common::{
    read_nofollow_utf8_with_tamper_code, resolve_cortex_db_path, resolve_workspace_namespace,
    resolve_workspace_or_cwd, validate_safe_cli_output_path,
};
use crate::adr::stamp_markdown_document;
use crate::cli::{ExportRuleArgs, SynthesizeRuleArgs};
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use crate::harnesses::io_safe::{verify_dir_chain_nofollow, write_regular_nofollow};
use crate::ipc::resolve_client_egress_mode;
use crate::rule_synth_gate::{
    collect_clean_corpus_files_nofollow, execute_blind_rule_synthesis_gate,
    BlindSynthesisBundleEnvelope,
};
use crate::runtime_init::{verify_in_process_ast_engine, SubcommandLazyResource};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::CORTEX_ORIGIN_TRACE_ENV;
use cortex_core::{
    load_ast_rules_from_yaml_str, load_scip_assertions_from_yaml_str, BlindAdversarialTestSuite,
    EpistemicStatus, NodeType, ProducerRuleDraft, SqlitePool,
};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn reject_if_subagent(cmd_label: &str) -> Option<ExitCode> {
    if std::env::var_os(CORTEX_ORIGIN_TRACE_ENV)
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        eprintln!(
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is non-empty; subagent sessions cannot run `{cmd_label}`."
        );
        return Some(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }
    None
}

fn sanitize_slug(raw: &str) -> String {
    let s: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = s.trim_matches('-');
    if trimmed.is_empty() {
        "exported-rule".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn run_export_rule_cli(args: ExportRuleArgs) -> ExitCode {
    if let Some(code) = reject_if_subagent("cortex export-rule") {
        return code;
    }
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let ns = resolve_workspace_namespace(&ws, None);
    let egress = resolve_client_egress_mode(
        std::env::var("CORTEX_EGRESS_MODE").ok().as_deref(),
        false,
    );

    if let Some(ref explicit_out) = args.out
        && let Err((code, msg)) = validate_safe_cli_output_path(explicit_out, Some(&ws))
    {
        eprintln!("cortex export-rule: {msg}");
        return code;
    }

    let db_path = match resolve_cortex_db_path(args.db) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let pool = match SqlitePool::open_cortex(&db_path, 1) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("failed opening {}: {e}", db_path.display());
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let conn = match pool.acquire() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pool acquire failed: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let Some(node) = cortex_core::db::get_node_by_uid(&conn, &args.uid).ok().flatten() else {
        eprintln!("cortex export-rule: node '{}' not found", args.uid);
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };
    if node.namespace != ns {
        eprintln!(
            "NAMESPACE_BOLA_DENIED: refusing to export node '{}' outside workspace namespace '{}'",
            node.uid, ns
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if !matches!(
        node.epistemic_status,
        EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
    ) {
        eprintln!(
            "PRIVACY_WALL: refusing to export unverified {} node '{}'; run `cortex approve` first",
            node.epistemic_status.as_str(),
            node.uid
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if !node.sensitivity.is_allowed_for_egress(egress) {
        eprintln!(
            "PRIVACY_WALL: refusing to export {} node '{}' under `{egress}` egress",
            node.sensitivity.as_str(),
            node.uid
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let slug = sanitize_slug(&node.uid);
    let body_is_policy_yaml = load_ast_rules_from_yaml_str(&node.body, &node.uid).is_ok()
        || load_scip_assertions_from_yaml_str(&node.body, &node.uid)
            .ok()
            .is_some_and(|v| !v.is_empty());

    let dest = match args.out {
        Some(p) => p,
        None => {
            if node.node_type == NodeType::Rule || body_is_policy_yaml {
                if let Err(msg) = verify_dir_chain_nofollow(&ws, &[".cortex", "rules"]) {
                    eprintln!("cortex export-rule: {msg}");
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
                ws.join(".cortex/rules").join(format!("{slug}.yml"))
            } else {
                if let Err(msg) = verify_dir_chain_nofollow(&ws, &["docs", "adr"]) {
                    eprintln!("cortex export-rule: {msg}");
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
                ws.join("docs/adr").join(format!("{slug}.md"))
            }
        }
    };

    let export_as_md = dest.extension().and_then(|e| e.to_str()) == Some("md");
    let content = if export_as_md {
        let now_iso = monotonic_iso8601_utc();
        let draft_md = format!(
            "---\nuid: \"{}\"\ntitle: {}\nreversibility: \"{}\"\nsensitivity: \"{}\"\n---\n\n# {}\n\n{}\n",
            node.uid,
            serde_json::to_string(&node.title).unwrap_or_else(|_| format!("\"{}\"", node.uid)),
            node.reversibility.as_str(),
            node.sensitivity.as_str(),
            node.title,
            node.body.trim()
        );
        match stamp_markdown_document(&draft_md, &format!("docs/adr/{slug}.md"), &now_iso) {
            Ok((stamped, _, _)) => stamped,
            Err(e) => {
                eprintln!("cortex export-rule markdown render failed: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    } else if body_is_policy_yaml {
        node.body.clone()
    } else {
        let msg_json = serde_json::to_string(&format!("{}: {}", node.title, node.body.trim()))
            .unwrap_or_else(|_| "\"Exported CORTEX-OS rule\"".to_string());
        format!(
            "# Exported from verified CORTEX-OS node `{}`\nid: {slug}\nlanguage: Rust\nseverity: off\nmessage: {msg_json}\nrule:\n  pattern: $CORTEX_RULE_PLACEHOLDER\n",
            node.uid
        )
    };

    if let Err(e) = write_regular_nofollow(&dest, content.as_bytes()) {
        eprintln!("cortex export-rule write failed ({}): {e}", dest.display());
        return if e.kind() == std::io::ErrorKind::PermissionDenied {
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        } else {
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        };
    }

    if args.json {
        println!(
            "{}",
            json!({ "uid": node.uid, "exported_path": dest.display().to_string() })
        );
    } else {
        println!("cortex export-rule: exported {} -> {}", node.uid, dest.display());
    }
    ExitCode::from(EXIT_OK)
}

pub fn run_synthesize_rule_cli(
    args: SynthesizeRuleArgs,
    heavy_gate: &SubcommandLazyResource<()>,
) -> ExitCode {
    if let Some(code) = reject_if_subagent("cortex synthesize-rule") {
        return code;
    }
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Some(ref custom_out) = args.out_dir
        && !args.no_stage
        && let Err((code, msg)) = validate_safe_cli_output_path(custom_out, Some(&ws))
    {
        eprintln!("cortex synthesize-rule --out-dir error: {msg}");
        return code;
    }
    if let Err(err) = verify_in_process_ast_engine() {
        eprintln!("in-process AST engine error: {err}");
        return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
    }

    let bundle_path_opt = args.bundle.or(args.bundle_pos);
    let (draft, suite) = if let Some(ref bp) = bundle_path_opt {
        let raw = match read_nofollow_utf8_with_tamper_code(bp, 2 * 1024 * 1024) {
            Ok(s) => s,
            Err((code, msg)) => {
                eprintln!("cortex synthesize-rule bundle error: {msg}");
                return code;
            }
        };
        let env: BlindSynthesisBundleEnvelope = match serde_json::from_str(&raw) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("invalid synthesis bundle JSON: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        env.into_draft_and_suite(args.description.as_deref())
    } else {
        let Some(raw_rule_spec) = args.rule_yaml.as_deref() else {
            eprintln!("cortex synthesize-rule requires `--bundle <json>` or `--rule-yaml <file_or_yaml>`");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        let candidate_path = Path::new(raw_rule_spec);
        let rule_yaml = if fs::symlink_metadata(candidate_path).is_ok() {
            match read_nofollow_utf8_with_tamper_code(candidate_path, 256 * 1024) {
                Ok(s) => s,
                Err((code, msg)) => {
                    eprintln!("cortex synthesize-rule --rule-yaml error: {msg}");
                    return code;
                }
            }
        } else {
            raw_rule_spec.to_string()
        };
        (
            ProducerRuleDraft {
                producer_agent_id: args.generator_id.unwrap_or_default(),
                rule_yaml,
                blind_rule_description: args.description.unwrap_or_default(),
            },
            BlindAdversarialTestSuite {
                blind_tester_agent_id: args.tester_id.unwrap_or_default(),
                observed_description: None,
                must_catch: args.must_catch,
                must_pass: args.must_pass,
            },
        )
    };

    let clean_files = if let Some(ref clean_dir) = args.clean_dir {
        match collect_clean_corpus_files_nofollow(clean_dir) {
            Ok(files) => files,
            Err(msg) => {
                eprintln!("cortex synthesize-rule --clean-dir error: {msg}");
                return if msg.contains("POLICY_TAMPER_DETECTED") {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                };
            }
        }
    } else {
        Vec::new()
    };

    match execute_blind_rule_synthesis_gate(
        &ws,
        args.out_dir.as_deref(),
        args.no_stage,
        &draft,
        &suite,
        &clean_files,
    ) {
        Ok(report) => {
            if args.json {
                let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("heavy_inits".to_string(), json!(heavy_gate.init_call_count()));
                }
                if let Ok(s) = serde_json::to_string_pretty(&val) {
                    println!("{s}");
                }
            } else if report.accepted {
                println!(
                    "cortex synthesize-rule: ACCEPTED rule='{}' (distinct_shapes={}, must_catch={}/{}, must_pass={}, clean_repo_files={}, staged={}, heavy_inits={})",
                    report.rule_id,
                    report.distinct_ast_shapes,
                    report.must_catch_matched,
                    report.total_must_catch,
                    report.must_pass_total,
                    report.repo_files_checked,
                    report.staged_rule_path.as_deref().unwrap_or("<no-stage>"),
                    heavy_gate.init_call_count()
                );
            } else {
                eprintln!(
                    "cortex synthesize-rule: REJECTED rule='{}': {}",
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
        Err(msg) => {
            eprintln!("cortex synthesize-rule staging failed: {msg}");
            if msg.contains("POLICY_TAMPER_DETECTED") || msg.contains("symlink") {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else {
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        }
    }
}
