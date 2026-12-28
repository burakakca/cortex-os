//! `ADR-0022` Verification Contract regression suite:
//! 1. Recursive Clap `Cli::command()` DFS parity + `!is_infer_subcommands_set()` +
//!    `!is_infer_long_args_set()` + zero subcommand/arg aliases + exact flag polarity.
//! 2. Unified multi-level shell + inline-script + 6-harness ALLOW/DENY matrix (including
//!    `ADR-0020` read-only path confinement, workspace confinement, symlink escapes,
//!    file redirections vs `2>&1`/`2>/dev/null`, dynamic expansions, option termination).
//! 3. Binary runtime hardening unit checks (`write_sarif_checked`, `AuditLedgerStore::open_readonly`,
//!    `run_audit_revisions_cli_impl` zero-write & full `local_only` redaction, `run_critic_cli`
//!    fail-closed `"cloud_llm"` egress default).

#![forbid(unsafe_code)]

use super::temp_test_dir;
use crate::ci_check::protected::write_sarif_checked;
use crate::cli::{Cli, CriticArgs};
use crate::commands::audit_pack_cmd::{run_audit_revisions_cli_impl, run_audit_verify_cli_impl};
use crate::commands::scip_critic_cmd::run_critic_cli;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK, POLICY_TAMPER_DETECTED};
use crate::harnesses::HarnessId;
use crate::harnesses::antigravity::evaluate_antigravity_pre_tool_strict;
use crate::harnesses::claude::evaluate_claude_pre_tool_use_json;
use crate::harnesses::cursor::evaluate_cursor_before_shell_json;
use crate::harnesses::gemini_legacy::evaluate_before_tool_payload;
use crate::harnesses::guard_core::evaluate_pre_tool_use_for_harness;
use crate::harnesses::patch_shell_scan::{
    CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS, CortexCliClass, MUTATING_FORBIDDEN_CLI_PATHS,
    READ_ONLY_SAFE_SPECS, TOP_LEVEL_ALLOWED_BOOL_FLAGS, classify_cortex_cli_tokens, is_cli_flag,
    is_forbidden_or_conditional_cortex_subcmd,
};
use clap::{Command, CommandFactory, Parser};
use cortex_admin::AdminReadStore;
use cortex_admin::queries::REDACTED_LOCAL_ONLY_BODY;
use cortex_core::audit_ledger::{AuditLedgerInput, AuditLedgerStore, GENESIS_AUDIT_HASH};
use cortex_core::{
    ApprovalAttestation, CortexEngine, EpistemicStatus, NewNode, NodeType, PolicyControls,
    PolicyTemplateKind, Reversibility, SarifLog, Sensitivity, StageStatus,
    build_constitution_from_template, compute_policy_lock, write_policy_lock_nofollow,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn make_ws(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
    let base = temp_test_dir(tag);
    let ws = base.join("repo");
    let home = base.join("home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(ws.join(".cortex/packs")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::create_dir_all(home.join(".gemini/config/skills/foo")).unwrap();
    fs::write(ws.join("docs/adr/ADR-0019.md"), "# ADR-0019\n").unwrap();
    fs::write(ws.join("_cortex/decisions/ADR-0001.md"), "# ADR-0001\n").unwrap();
    fs::write(ws.join(".cortex/packs/starter.yml"), "pack_id: starter\n").unwrap();
    fs::write(ws.join("pack.yml"), "pack_id: local\n").unwrap();
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(home.join(".ssh/id_rsa"), "PRIVATE KEY\n").unwrap();
    fs::write(home.join(".gemini/config/skills/foo/SKILL.md"), "# skill\n").unwrap();
    (base, ws, home)
}

fn eval_agy(
    ws: &Path,
    home: &Path,
    tool: &str,
    args: Value,
) -> crate::harnesses::guard_core::PreToolUseDecision {
    evaluate_antigravity_pre_tool_strict(
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": tool, "args": args }
        }),
        Some(ws),
        Some(home),
    )
}

fn collect_clap_dfs_leaves(node: &Command, prefix: &[String], out: &mut Vec<Vec<String>>) {
    // Behavioral verification that `infer_long_args` is disabled on every node: abbreviating any
    // non-help long flag by 1 char MUST fail with `UnknownArgument`.
    for arg in node.get_arguments() {
        if let Some(long) = arg.get_long()
            && long != "help"
            && long.len() >= 3
        {
            let abbrev = format!("--{}", &long[..long.len() - 1]);
            let mut argv = vec!["cortex".to_string()];
            argv.extend(prefix.iter().cloned());
            argv.push(abbrev.clone());
            let err = Cli::try_parse_from(&argv).expect_err(&format!(
                "ADR-0022 invariant violated: infer_long_args accepted abbreviated `{abbrev}` on {:?}",
                prefix
            ));
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "abbreviated long flag `{abbrev}` on {:?} must fail UnknownArgument, got {err:?}",
                prefix
            );
        }
    }
    let subs: Vec<&Command> = node
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .collect();
    if subs.is_empty() {
        if !prefix.is_empty() {
            out.push(prefix.to_vec());
        }
        return;
    }
    for sub in subs {
        let name = sub.get_name();
        assert!(
            sub.get_all_aliases().next().is_none(),
            "ADR-0022 invariant violated: subcommand `{name}` under {:?} declares Clap alias(es)",
            prefix
        );
        assert!(
            sub.get_short_flag().is_none() && sub.get_long_flag().is_none(),
            "ADR-0022 invariant violated: subcommand `{name}` under {:?} declares flag-subcommand alias",
            prefix
        );
        // Behavioral verification that `infer_subcommands` is disabled on every container node:
        // passing a 1-char-truncated prefix of `name` (when it doesn't collide with another exact
        // sibling name) MUST fail with `InvalidSubcommand`.
        if name.len() >= 2 {
            let abbrev = &name[..name.len() - 1];
            let collides_sibling = node.get_subcommands().any(|s| s.get_name() == abbrev);
            if !collides_sibling {
                let mut argv = vec!["cortex".to_string()];
                argv.extend(prefix.iter().cloned());
                argv.push(abbrev.to_string());
                let err = Cli::try_parse_from(&argv).expect_err(&format!(
                    "ADR-0022 invariant violated: infer_subcommands accepted `{abbrev}` for `{name}` under {:?}",
                    prefix
                ));
                assert_eq!(
                    err.kind(),
                    clap::error::ErrorKind::InvalidSubcommand,
                    "abbreviated subcommand `{abbrev}` under {:?} must fail InvalidSubcommand, got {err:?}",
                    prefix
                );
            }
        }
        let mut next = prefix.to_vec();
        next.push(name.to_string());
        collect_clap_dfs_leaves(sub, &next, out);
    }
}

fn find_clap_node<'a>(root: &'a Command, path: &[&str]) -> Option<&'a Command> {
    let mut cur = root;
    for seg in path {
        cur = cur.get_subcommands().find(|s| s.get_name() == *seg)?;
    }
    Some(cur)
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn adr0022_recursive_clap_dfs_parity_anti_infer_anti_alias_and_flag_polarity() {
    let root = Cli::command();

    // 1. Root `Cli` must declare strictly boolean flags matching `TOP_LEVEL_ALLOWED_BOOL_FLAGS`
    //    (zero value-taking global flags, `ADR-0022` §2.1).
    let mut root_flags: BTreeSet<String> = BTreeSet::new();
    for arg in root.get_arguments() {
        if arg.get_id() == "help" {
            continue;
        }
        assert!(
            !arg.get_action().takes_values(),
            "ADR-0022 §2.1 violated: root Cli flag `{}` must not take a value",
            arg.get_id()
        );
        assert!(
            arg.get_all_aliases().is_none_or(|a| a.is_empty()),
            "ADR-0022 §2.1 violated: root Cli flag `{}` must not declare aliases",
            arg.get_id()
        );
        if let Some(short) = arg.get_short() {
            root_flags.insert(format!("-{short}"));
        }
        if let Some(long) = arg.get_long() {
            root_flags.insert(format!("--{long}"));
        }
    }
    let expected_root_flags: BTreeSet<String> = TOP_LEVEL_ALLOWED_BOOL_FLAGS
        .iter()
        .copied()
        .filter(|f| !matches!(*f, "-h" | "--help"))
        .map(String::from)
        .collect();
    assert_eq!(
        root_flags, expected_root_flags,
        "root Cli flags drifted from TOP_LEVEL_ALLOWED_BOOL_FLAGS"
    );

    // 2. Recursive Clap DFS walk verifying `!infer_subcommands`, `!infer_long_args`, and 0 aliases.
    let mut clap_leaves: Vec<Vec<String>> = Vec::new();
    collect_clap_dfs_leaves(&root, &[], &mut clap_leaves);
    let clap_leaf_set: BTreeSet<Vec<String>> = clap_leaves.iter().cloned().collect();
    assert_eq!(
        clap_leaf_set.len(),
        clap_leaves.len(),
        "duplicate Clap DFS leaves"
    );

    let ro_set: BTreeSet<Vec<String>> = READ_ONLY_SAFE_SPECS
        .iter()
        .filter(|s| s.path != ["help"])
        .map(|s| s.path.iter().map(|p| (*p).to_string()).collect())
        .collect();
    let mut_set: BTreeSet<Vec<String>> = MUTATING_FORBIDDEN_CLI_PATHS
        .iter()
        .map(|p| p.iter().map(|s| (*s).to_string()).collect())
        .collect();

    // Mutually disjoint.
    let overlap: Vec<&Vec<String>> = ro_set.intersection(&mut_set).collect();
    assert!(
        overlap.is_empty(),
        "ReadOnlySafe and MutatingForbidden overlap: {overlap:?}"
    );

    // Stage 2a `policy external-host` & `policy git-local-write` explicitly classified MutatingForbidden.
    assert!(mut_set.contains(&vec!["policy".to_string(), "external-host".to_string()]));
    assert!(mut_set.contains(&vec!["policy".to_string(), "git-local-write".to_string()]));

    // `ADR-20261225-3CBE7C`: `adr stamp --no-db` is strictly boolean with zero aliases and stays `MutatingForbidden`.
    assert!(mut_set.contains(&vec!["adr".to_string(), "stamp".to_string()]));
    let adr_stamp_node = find_clap_node(&root, &["adr", "stamp"])
        .expect("missing Clap node for `adr stamp`");
    assert!(adr_stamp_node.get_all_aliases().next().is_none());
    let no_db_arg = adr_stamp_node
        .get_arguments()
        .find(|a| a.get_long() == Some("no-db"))
        .expect("missing `--no-db` on `adr stamp`");
    assert!(!no_db_arg.get_action().takes_values());
    assert!(no_db_arg.get_short().is_none());
    assert!(
        no_db_arg.get_all_short_aliases().is_none_or(|a| a.is_empty()),
        "ADR-20261225-3CBE7C invariant violated: `adr stamp --no-db` must not declare short aliases"
    );
    assert!(
        no_db_arg.get_all_aliases().is_none_or(|a| a.is_empty()),
        "ADR-20261225-3CBE7C invariant violated: `adr stamp --no-db` must not declare aliases"
    );
    assert!(matches!(
        classify_cortex_cli_tokens(&["adr", "stamp", "--staged", "--no-db"]),
        CortexCliClass::MutatingForbidden(_)
    ));

    // `ADR-20261222-9807F7`: `adr review` is strictly `MutatingForbidden` with zero subcommand or
    // flag aliases across all modes.
    assert!(mut_set.contains(&vec!["adr".to_string(), "review".to_string()]));
    let adr_review_node = find_clap_node(&root, &["adr", "review"])
        .expect("missing Clap node for `adr review`");
    assert!(adr_review_node.get_all_aliases().next().is_none());
    for arg in adr_review_node.get_arguments() {
        assert!(
            arg.get_all_aliases().is_none_or(|a| a.is_empty()),
            "ADR-20261222-9807F7 invariant violated: `adr review` arg `{}` must not declare aliases",
            arg.get_id()
        );
    }
    for mode_argv in [
        &["adr", "review", "ADR-0005", "--reaffirm"][..],
        &["adr", "review", "ADR-0005", "--contest", "--reason", "x"][..],
        &["adr", "review", "ADR-0005", "--resolve-contest"][..],
        &["adr", "review", "ADR-0005", "--deprecate"][..],
        &["adr", "review", "ADR-0005", "--co-sign"][..],
        &["adr", "review", "--import-ledger"][..],
    ] {
        assert!(matches!(
            classify_cortex_cli_tokens(mode_argv),
            CortexCliClass::MutatingForbidden(_)
        ));
    }

    // `ADR-0027`: `grant reauth-session` is strictly `MutatingForbidden` with zero subcommand/flag
    // aliases, and `--allow-subagents` on `grant approve`/`add` is strictly boolean with zero aliases.
    assert!(mut_set.contains(&vec!["grant".to_string(), "reauth-session".to_string()]));
    let reauth_node = find_clap_node(&root, &["grant", "reauth-session"])
        .expect("missing Clap node for `grant reauth-session`");
    assert!(reauth_node.get_all_aliases().next().is_none());
    for arg in reauth_node.get_arguments() {
        assert!(
            arg.get_all_aliases().is_none_or(|a| a.is_empty()),
            "ADR-0027 invariant violated: `grant reauth-session` arg `{}` must not declare aliases",
            arg.get_id()
        );
    }
    for grant_leaf in [&["grant", "approve"][..], &["grant", "add"][..]] {
        let node = find_clap_node(&root, grant_leaf)
            .unwrap_or_else(|| panic!("missing Clap node for {grant_leaf:?}"));
        let allow_subagents = node
            .get_arguments()
            .find(|a| a.get_long() == Some("allow-subagents"))
            .unwrap_or_else(|| panic!("missing `--allow-subagents` on {grant_leaf:?}"));
        assert!(!allow_subagents.get_action().takes_values());
        assert!(
            allow_subagents
                .get_all_aliases()
                .is_none_or(|a| a.is_empty()),
            "`--allow-subagents` on {grant_leaf:?} must not declare aliases"
        );
        assert!(matches!(
            classify_cortex_cli_tokens(&[grant_leaf[0], grant_leaf[1], "--allow-subagents"]),
            CortexCliClass::MutatingForbidden(_)
        ));
    }

    // `consolidate --stage-shadow`, `--dismiss-shadow`, `--show-shadow`, and `--all-shadow`
    // declare zero aliases and stay `MutatingForbidden` in agent shells.
    let consolidate_node =
        find_clap_node(&root, &["consolidate"]).expect("missing Clap node for `consolidate`");
    for (flag_name, takes_values, sample_argv) in [
        ("stage-shadow", true, &["consolidate", "--stage-shadow", "SHAD-01"][..]),
        ("dismiss-shadow", true, &["consolidate", "--dismiss-shadow", "SHAD-01"][..]),
        ("show-shadow", true, &["consolidate", "--show-shadow", "SHAD-01"][..]),
        ("all-shadow", false, &["consolidate", "--all-shadow"][..]),
    ] {
        let arg = consolidate_node
            .get_arguments()
            .find(|a| a.get_long() == Some(flag_name))
            .unwrap_or_else(|| panic!("missing `--{flag_name}` on `consolidate`"));
        assert_eq!(arg.get_action().takes_values(), takes_values);
        assert!(
            arg.get_all_aliases().is_none_or(|a| a.is_empty()),
            "`--{flag_name}` on `consolidate` must not declare aliases"
        );
        assert!(matches!(
            classify_cortex_cli_tokens(sample_argv),
            CortexCliClass::MutatingForbidden(_)
        ));
    }

    // `serve --detach/--stop/--replace/--json` are strictly boolean with zero aliases and stay `MutatingForbidden`.
    let serve_node = find_clap_node(&root, &["serve"]).expect("missing Clap node for `serve`");
    for flag_name in ["detach", "stop", "replace", "json"] {
        let arg = serve_node
            .get_arguments()
            .find(|a| a.get_long() == Some(flag_name))
            .unwrap_or_else(|| panic!("missing `--{flag_name}` on `serve`"));
        assert!(!arg.get_action().takes_values());
        assert!(
            arg.get_all_aliases().is_none_or(|a| a.is_empty()),
            "`--{flag_name}` on `serve` must not declare aliases"
        );
        let long_flag = format!("--{flag_name}");
        assert!(matches!(
            classify_cortex_cli_tokens(&["serve", &long_flag]),
            CortexCliClass::MutatingForbidden(_)
        ));
    }

    // `ADR-20261227-84F0B9`: `adr import` is strictly `MutatingForbidden` with zero aliases, and
    // `--vanilla` / `--dir` on `adr health`, `adr site`, and `adr lint` are excluded from
    // `READ_ONLY_SAFE_SPECS` (fail-closed `H12` boundary in agent shells).
    assert!(mut_set.contains(&vec!["adr".to_string(), "import".to_string()]));
    let adr_import_node =
        find_clap_node(&root, &["adr", "import"]).expect("missing Clap node for `adr import`");
    assert!(adr_import_node.get_all_aliases().next().is_none());
    for arg in adr_import_node.get_arguments() {
        assert!(
            arg.get_all_aliases().is_none_or(|a| a.is_empty()),
            "`adr import` arg `{}` must not declare aliases",
            arg.get_id()
        );
    }
    for (sub_path, flag_names) in [
        (&["adr", "health"][..], &["vanilla", "dir"][..]),
        (&["adr", "site"][..], &["vanilla", "dir"][..]),
        (&["adr", "lint"][..], &["dir"][..]),
    ] {
        let node = find_clap_node(&root, sub_path)
            .unwrap_or_else(|| panic!("missing Clap node for {sub_path:?}"));
        for &flag_name in flag_names {
            let arg = node
                .get_arguments()
                .find(|a| a.get_long() == Some(flag_name))
                .unwrap_or_else(|| panic!("missing `--{flag_name}` on {sub_path:?}"));
            assert!(
                arg.get_all_aliases().is_none_or(|a| a.is_empty()),
                "`--{flag_name}` on {sub_path:?} must not declare aliases"
            );
        }
    }
    assert!(matches!(
        classify_cortex_cli_tokens(&["adr", "import", "--sensitivity", "shareable"]),
        CortexCliClass::MutatingForbidden(_)
    ));
    assert!(matches!(
        classify_cortex_cli_tokens(&["adr", "site", "--vanilla"]),
        CortexCliClass::MutatingForbidden(_)
    ));
    for h12_denied in [
        &["adr", "health", "--vanilla"][..],
        &["adr", "health", "--dir", "docs/decisions"][..],
        &["adr", "lint", "--dir", "docs/decisions"][..],
    ] {
        assert!(
            !matches!(classify_cortex_cli_tokens(h12_denied), CortexCliClass::ReadOnlySafe { .. }),
            "H12 violation: agent shell must fail closed on {h12_denied:?}"
        );
    }
    assert!(matches!(
        classify_cortex_cli_tokens(&["adr", "lint"]),
        CortexCliClass::ReadOnlySafe { .. }
    ));
    assert!(matches!(
        classify_cortex_cli_tokens(&["adr", "health", "--json", "--strict"]),
        CortexCliClass::ReadOnlySafe { .. }
    ));

    // Exhaustive: every Clap DFS leaf is classified, and zero stale entries exist.
    let union: BTreeSet<Vec<String>> = ro_set.union(&mut_set).cloned().collect();
    let unclassified: Vec<&Vec<String>> = clap_leaf_set.difference(&union).collect();
    let stale: Vec<&Vec<String>> = union.difference(&clap_leaf_set).collect();
    assert!(
        unclassified.is_empty(),
        "ADR-0022 Clap parity failure — unclassified CLI leaves: {unclassified:?}"
    );
    assert!(
        stale.is_empty(),
        "ADR-0022 Clap parity failure — stale classifier entries not in Cli::command(): {stale:?}"
    );

    // 3. Per-command ReadOnlySafe flag polarity & zero flag aliases check against Clap Command.
    for spec in READ_ONLY_SAFE_SPECS.iter().filter(|s| s.path != ["help"]) {
        let cmd = find_clap_node(&root, spec.path)
            .unwrap_or_else(|| panic!("missing Clap Command for {:?}", spec.path));
        for &flag in spec.allowed_bool_flags {
            if matches!(flag, "-h" | "--help") {
                continue;
            }
            let long_name = flag.strip_prefix("--").expect("long bool flag");
            let arg = cmd
                .get_arguments()
                .find(|a| a.get_long() == Some(long_name))
                .unwrap_or_else(|| panic!("bool flag `{flag}` missing on Clap {:?}", spec.path));
            assert!(
                !arg.get_action().takes_values(),
                "flag `{flag}` on {:?} takes a value in Clap but is listed as bool",
                spec.path
            );
            assert!(
                arg.get_all_aliases().is_none_or(|a| a.is_empty()),
                "flag `{flag}` on {:?} must not declare aliases",
                spec.path
            );
        }
        for &flag in spec.allowed_value_flags {
            let long_name = flag.strip_prefix("--").expect("long value flag");
            let arg = cmd
                .get_arguments()
                .find(|a| a.get_long() == Some(long_name))
                .unwrap_or_else(|| panic!("value flag `{flag}` missing on Clap {:?}", spec.path));
            assert!(
                arg.get_action().takes_values(),
                "flag `{flag}` on {:?} is boolean in Clap but listed as value flag",
                spec.path
            );
            assert!(
                arg.get_all_aliases().is_none_or(|a| a.is_empty()),
                "flag `{flag}` on {:?} must not declare aliases",
                spec.path
            );
        }
    }

    // 4. Live classifier checks across EVERY MutatingForbidden leaf and EVERY ReadOnlySafe leaf.
    for &path in MUTATING_FORBIDDEN_CLI_PATHS {
        let cls = classify_cortex_cli_tokens(path);
        assert!(
            matches!(cls, CortexCliClass::MutatingForbidden(_)),
            "MutatingForbidden leaf {path:?} must classify MutatingForbidden, got {cls:?}"
        );
    }
    for spec in READ_ONLY_SAFE_SPECS {
        let cls = classify_cortex_cli_tokens(spec.path);
        assert!(
            matches!(cls, CortexCliClass::ReadOnlySafe { .. }),
            "ReadOnlySafe leaf {:?} must classify ReadOnlySafe, got {cls:?}",
            spec.path
        );
    }
    assert!(matches!(
        classify_cortex_cli_tokens(&["scip"]),
        CortexCliClass::ReadOnlySafe { .. }
    ));
    assert!(matches!(
        classify_cortex_cli_tokens(&["--version", "--ast-grep"]),
        CortexCliClass::ReadOnlySafe { .. }
    ));

    // 5. `is_forbidden_or_conditional_cortex_subcmd` sync with all mutating & 7 conditional parents.
    for &cond in CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS {
        assert!(
            is_forbidden_or_conditional_cortex_subcmd(cond),
            "conditional top-level `{cond}` must return true"
        );
    }
    for &path in MUTATING_FORBIDDEN_CLI_PATHS {
        assert!(
            is_forbidden_or_conditional_cortex_subcmd(path[0]),
            "mutating top-level `{}` must return true",
            path[0]
        );
    }
    for pure_ro in [
        "status", "doctor", "recall", "ci-check", "eval", "help", "rb", "r",
    ] {
        assert!(
            !is_forbidden_or_conditional_cortex_subcmd(pure_ro),
            "non-mutating/non-conditional `{pure_ro}` must return false"
        );
    }

    // 6. Strict `is_cli_flag` predicate (`ADR-0022` §2.1).
    for yes in ["-V", "-h", "-1", "--json", "--sarif-out=/tmp/x", "--a"] {
        assert!(is_cli_flag(yes), "expected is_cli_flag({yes:?}) == true");
    }
    for no in ["", "-", "--", "---", "--=x", "-=", "adr", "lint"] {
        assert!(!is_cli_flag(no), "expected is_cli_flag({no:?}) == false");
    }
}

#[test]
fn adr0022_verification_contract_shell_inline_script_and_six_harnesses() {
    let (base, ws, home) = make_ws("adr22-matrix");
    let outside_md = base.join("outside.md");
    fs::write(&outside_md, "# outside\n").unwrap();
    let symlink_escape = ws.join("docs/adr/escape-link.md");
    std::os::unix::fs::symlink(&outside_md, &symlink_escape).unwrap();

    // 1. Full ADR-0022 ALLOW matrix.
    let allow_cmds = [
        "cortex adr lint docs/adr/ADR-0019.md",
        "cortex adr lint -- docs/adr/ADR-0019.md",
        "cortex adr lint --json docs/adr/ADR-0019.md",
        "cortex adr lint _cortex/decisions/ADR-0001.md",
        "cortex adr audit",
        "cortex adr audit --json",
        "cortex rules lint",
        "cortex rules lint --json",
        "cortex rules pack list",
        "cortex rules pack list --builtin --json",
        "cortex rules pack list --installed --json",
        "cortex rules pack verify pack.yml",
        "cortex rules pack verify --builtin sql-injection-guard --json",
        "cortex rules pack verify --builtin=security-basics",
        "cortex rules pack verify .cortex/packs/starter.yml --allow-unsigned --json",
        "cortex rules pack verify --require-signature pack.yml",
        "cortex scip --json 2>&1",
        "cortex adr lint docs/adr 2>/dev/null",
        "cortex stats quality --days 7 --json",
        "cortex stats quality --days 7 --since-current-build --json",
        "cortex audit verify --json",
        "cortex audit revisions --limit 10",
        "cortex audit revisions --entity-id ADR-0019 --json",
        "cortex ci-check --tier 1 --base HEAD --head HEAD --no-ignore --json",
        "cortex critic --files src/lib.rs --json",
        "cortex critic --files=src/lib.rs --json",
        "cortex recall 'auth' --token-budget 1024",
        "cortex eval --embedder deterministic --json",
        "cortex --version --ast-grep",
        "cortex -V",
        "cortex --help",
        "cortex --help --all",
        "cortex --all --help",
        "cortex -h --all",
        "cortex help --all",
        "cortex help adr lint",
        "env -C docs/adr cortex adr lint ADR-0019.md",
        "env -- cortex adr lint docs/adr/ADR-0019.md",
        "command -- cortex rules lint",
        "arch -arch arm64 cortex adr lint docs/adr/ADR-0019.md",
        "bash -c 'cortex adr lint docs/adr/ADR-0019.md'",
        "python3 -c \"open('target/release/cortex', 'rb').read()\"",
    ];
    for cmd in allow_cmds {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd }));
        assert_eq!(
            dec.decision, "allow",
            "ADR-0022 ALLOW command `{cmd}` was denied: {dec:?}"
        );
    }

    // 2. Full ADR-0022 DENY matrix.
    let deny_cmds = [
        "cortex adr stamp",
        "cortex --all approve",
        "cortex --all adr stamp",
        "cortex --all scip index",
        "cortex --all=1 --help",
        "cortex --help --all > /tmp/out",
        "cortex adr stamp --staged --no-db",
        "cortex adr veto",
        "cortex adr supersede ADR-0001 --by ADR-0002",
        "cortex adr adopt ADR-0001",
        "cortex adr revoke ADR-0001 --reason x",
        "cortex adr add ./ext.md",
        "cortex adr update",
        "cortex adr site",
        "cortex rules pack install foo.pack",
        "cortex rules pack install --builtin sql-injection-guard",
        "cortex rules pack uninstall sql-injection-guard",
        "cortex rules pack uninstall --help",
        "cortex rules pack sign pack.yml --signer alice --sign-key ~/.ssh/id_ed25519",
        "cortex rules pack sign --help",
        "cortex rules pack list --workspace /tmp",
        "cortex rules pack list foo",
        "cortex rules pack verify --builtin ../evil",
        "cortex rules pack verify --builtin=UPPER_CASE",
        "cortex rules pack verify --builtin sql-injection-guard pack.yml",
        "cortex rules pack verify --builtin sql-injection-guard -- pack.yml",
        "cortex rules pack verify --builtin sql-injection-guard --require-signature",
        "cortex rules pack verify --builtin sql-injection-guard --allow-unsigned",
        "cortex rules pack verify --builtin sql-injection-guard --builtin security-basics",
        "cortex rules pack verify --require-signature --allow-unsigned pack.yml",
        "cortex --json rules --workspace /tmp pack --allow-unsigned install foo.pack",
        "cortex rules --workspace /tmp pack install foo.pack",
        "cortex rules pack --allow-unsigned install foo.pack",
        "cortex policy external-host hands-off",
        "cortex policy git-local-write workspace-allowed",
        "cortex grant reauth-session --pid 1234",
        "cortex grant reauth-session --revoke-all",
        "cortex grant reauth-session --help",
        "cortex grant approve GRQ-12345678 --ttl 1h --allow-subagents",
        "cortex grant add --path docs/ref --mode read --ttl 1h --allow-subagents",
        "cortex serve --detach",
        "cortex serve --detach --replace",
        "cortex serve --stop",
        "cortex ci-check --sarif-out /tmp/x.sarif",
        "cortex ci-check --sarif-out=/tmp/x.sarif",
        "cortex ci-check --policy-approved",
        "cortex ci-check --suppression-approved",
        "cortex ci-check --policy-dir /tmp/r",
        "cortex ci-check --base-scip a.scip",
        "cortex ci-check --rename-map r.tsv",
        "cortex ci-check --workspace /tmp",
        "cortex adr lint ~/.ssh/id_rsa",
        "cortex adr lint /tmp/outside.md",
        "cortex adr lint ../outside.md",
        "cortex adr lint docs/adr/escape-link.md",
        "cortex adr lint ~/.gemini/config/skills/foo/SKILL.md",
        "env -C /etc cortex adr lint passwd",
        "env -- cortex adr stamp",
        "command -- cortex adr stamp",
        "arch -arch arm64 cortex adr stamp",
        "arch -arch arm64 cortex rules pack install foo.pack",
        "arch -arch arm64 cortex adr lint /tmp/outside.md",
        "env -- cortex adr lint /tmp/outside.md",
        "command -- cortex adr lint /tmp/outside.md",
        "cd /tmp && cortex adr lint outside.md",
        "eval \"cortex adr lint /tmp/outside.md\"",
        "bash -c 'cortex adr lint /tmp/outside.md'",
        "cortex adr audit --lockfile /tmp/adr.lock",
        "cortex adr audit --dest-dir /tmp",
        "cortex rules lint --rules-dir /tmp/r",
        "cortex rules pack verify .env",
        "cortex rules pack verify /tmp/evil.pack",
        "cortex rules pack verify --workspace /tmp pack.yml",
        "cortex recall --verify-local-endpoint auth",
        "cortex recall --socket /tmp/s auth",
        "cortex audit verify --events-db /tmp/e.db",
        "cortex audit revisions --db /tmp/c.db",
        "cortex audit revisions --workspace /tmp",
        "cortex audit export --out /tmp/a.jsonl",
        "cortex stats tokens",
        "cortex stats quality --metrics-file /tmp/m.jsonl",
        "cortex eval --ugate-corpus /tmp/c.json",
        "cortex critic --packs-dir /tmp/p",
        "cortex critic --synthesize-rule b.json",
        "cortex critic --diff=--output=/tmp/x",
        "cortex adr $SUB",
        "cortex rules pack verify > /tmp/x",
        "cortex rules pack verify pack.yml >> /tmp/x",
        "cortex adr audit >&3",
        "(cortex rules pack verify pack.yml) > /tmp/x",
        "cortex rules pack verify pack.yml <<< x",
        "cortex adr unknown-subcmd",
        "cortex rules pack unknown",
        "cortex adr",
        "cortex rules",
        "cortex audit",
        "cortex stats",
        "cortex -- approve",
        "cortex - approve",
        "cortex -h approve",
        "cortex -V scip",
        "cortex --version=1",
        "cortex scip --",
        "cortex scip --force=true",
        "cortex adr LINT docs/adr/ADR-0019.md",
        "CORTEX APPROVE MUT-1",
        "CORTEX ADR STAMP",
        "c\"\"ortex rules pack install foo.pack",
        "python3 -c \"import os; os.system('cortex adr stamp')\"",
        "python3 -c \"import os; os.system('cortex --json rules --workspace /tmp pack --allow-unsigned install foo.pack')\"",
        "python3 -c \"import os; os.system('cortex ci-check --sarif-out=/tmp/x.sarif')\"",
        "python3 -c \"import os; os.system('cortex scip --force=true')\"",
        "python3 -c \"import subprocess; subprocess.run(['cortex', 'stats', 'tokens'])\"",
        "python3 -c \"open('target/release/cortex', 'adr')\"",
        "python3 -c \"open('target/release/cortex', 'stats')\"",
        "python3 -c \"open('target/release/cortex', 'rules')\"",
        "python3 -c \"open('target/release/cortex', 'audit')\"",
    ];
    for cmd in deny_cmds {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd }));
        assert_eq!(
            dec.decision, "deny",
            "ADR-0022 DENY command `{cmd}` was allowed: {dec:?}"
        );
    }

    // 3. `run_workflow(Script)` and `manage_task(send_input)` parity.
    let wf_deny = eval_agy(
        &ws,
        &home,
        "run_workflow",
        json!({ "Script": "import os\nos.system('cortex rules pack install foo.pack')\n" }),
    );
    assert_eq!(
        wf_deny.decision, "deny",
        "run_workflow must deny rules pack install"
    );

    let task_deny = eval_agy(
        &ws,
        &home,
        "manage_task",
        json!({ "Action": "send_input", "TaskId": "t1", "Input": "cortex stats tokens\n" }),
    );
    assert_eq!(
        task_deny.decision, "deny",
        "manage_task send_input must deny stats tokens"
    );

    // 4. All 6 harnesses parity (ALLOW read-only linters, DENY mutating/override/outside).
    let ws_str = ws.to_string_lossy().to_string();
    for cmd in [
        "cortex adr lint docs/adr/ADR-0019.md",
        "cortex rules lint",
        "cortex rules pack verify pack.yml",
    ] {
        assert_eq!(
            eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd })).decision,
            "allow"
        );
        assert_eq!(
            evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            ),
            json!({}),
            "claude must pass through `{cmd}` with `{{}}`"
        );
        assert_eq!(
            evaluate_cursor_before_shell_json(
                &json!({ "cwd": ws_str, "command": cmd }),
                Some(&ws),
                Some(&home)
            )["permission"],
            "allow",
            "cursor must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::OpenCode,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "allow",
            "opencode must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::Pi,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "allow",
            "pi must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_before_tool_payload(
                &json!({ "cwd": ws_str, "tool_name": "run_shell_command", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            ).decision,
            "allow",
            "gemini-legacy must allow `{cmd}`"
        );
    }
    for cmd in [
        "cortex adr stamp",
        "cortex --all approve",
        "cortex --all adr stamp",
        "cortex --all scip index",
        "cortex --all=1 --help",
        "cortex --help --all > /tmp/out",
        "cortex adr stamp --staged --no-db",
        "cortex rules pack install foo.pack",
        "cortex ci-check --sarif-out /tmp/x.sarif",
        "cortex adr lint /tmp/outside.md",
        "cortex stats tokens",
        "cortex grant reauth-session --pid 1234",
    ] {
        assert_eq!(
            eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd })).decision,
            "deny"
        );
        assert_eq!(
            evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )["hookSpecificOutput"]["permissionDecision"],
            "deny",
            "claude must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_cursor_before_shell_json(
                &json!({ "cwd": ws_str, "command": cmd }),
                Some(&ws),
                Some(&home)
            )["permission"],
            "deny",
            "cursor must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::OpenCode,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "deny",
            "opencode must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::Pi,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "deny",
            "pi must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_before_tool_payload(
                &json!({ "cwd": ws_str, "tool_name": "run_shell_command", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            ).decision,
            "deny",
            "gemini-legacy must deny `{cmd}`"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0022_binary_hardening_sarif_output_path_validation() {
    let base = temp_test_dir("adr22-sarif");
    let ws = base.join("ws");
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    let empty_log = SarifLog {
        schema: "https://json.schemastore.org/sarif-2.1.0.json".to_string(),
        version: "2.1.0".to_string(),
        runs: Vec::new(),
    };

    let mut bad_targets = vec![
        ws.join("AGENTS.md"),
        ws.join(".cortex/rules/x.yml"),
        ws.join(".github/workflows/ci.yml"),
        PathBuf::from("~/.ssh/x"),
        ws.join("../escape.sarif"),
    ];
    if let Some(real_home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        bad_targets.push(real_home.join(".ssh/adr22-sarif-test.sarif"));
    }

    for target in bad_targets {
        let err = write_sarif_checked(&target, &ws, &empty_log).expect_err(&format!(
            "write_sarif_checked must reject `{}`",
            target.display()
        ));
        assert_eq!(
            err.0,
            POLICY_TAMPER_DETECTED,
            "expected EXIT 78 for `{}`, got {err:?}",
            target.display()
        );
        assert!(
            err.1.contains("POLICY_TAMPER_DETECTED"),
            "expected POLICY_TAMPER_DETECTED msg for `{}`, got {err:?}",
            target.display()
        );
    }

    let safe_out = ws.join("report.sarif");
    write_sarif_checked(&safe_out, &ws, &empty_log).expect("clean workspace SARIF target succeeds");
    assert!(safe_out.is_file());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0022_binary_hardening_audit_verify_readonly_and_revisions_zero_write_redaction() {
    let base = temp_test_dir("adr22-audit");
    let events_db = base.join("events.sqlite");

    // 1. Populated `events.sqlite` chmod 0444: `open_readonly` verifies intact chain & rejects writes.
    {
        let rw = AuditLedgerStore::open(&events_db).expect("open rw");
        rw.append_entry(&AuditLedgerInput {
            entry_id: "AUD-ADR22-1".into(),
            actor: "human".into(),
            action: "GRANT_APPROVED".into(),
            target_uid: Some("GRT-1".into()),
            namespace: "ws:test".into(),
            detail_json: "{}".into(),
            created_at: "2026-12-06T12:00:00Z".into(),
        })
        .expect("append");
    }
    fs::set_permissions(&events_db, fs::Permissions::from_mode(0o444)).unwrap();

    let ro = AuditLedgerStore::open_readonly(&events_db).expect("open 0444 events.sqlite readonly");
    let rep = ro.verify_chain().expect("verify 0444 chain");
    assert!(rep.ok && rep.total_entries == 1);

    let write_err = ro
        .append_entry(&AuditLedgerInput {
            entry_id: "AUD-ADR22-WRITE-FAIL".into(),
            actor: "attacker".into(),
            action: "FORGE".into(),
            target_uid: None,
            namespace: "ws:test".into(),
            detail_json: "{}".into(),
            created_at: "2026-12-06T12:01:00Z".into(),
        })
        .expect_err("readonly store must reject writes with SQLITE_READONLY");
    let write_err_str = write_err.to_string().to_ascii_lowercase();
    assert!(
        write_err_str.contains("readonly") || write_err_str.contains("read-only"),
        "expected SQLITE_READONLY error, got: {write_err}"
    );
    drop(ro);

    // CLI `audit verify` on 0444 events.sqlite succeeds cleanly with EXIT_OK.
    assert_eq!(
        run_audit_verify_cli_impl(Some(events_db.clone()), true),
        ExitCode::from(EXIT_OK)
    );

    // Tampered chain detection under `open_readonly` (fresh DB tampered before chmod 0444).
    let tampered_db = base.join("tampered_events.sqlite");
    {
        let rw = AuditLedgerStore::open(&tampered_db).expect("open rw tampered");
        rw.append_entry(&AuditLedgerInput {
            entry_id: "AUD-ADR22-TAMPER".into(),
            actor: "human".into(),
            action: "GRANT_APPROVED".into(),
            target_uid: Some("GRT-T".into()),
            namespace: "ws:test".into(),
            detail_json: "{}".into(),
            created_at: "2026-12-06T12:00:00Z".into(),
        })
        .expect("append");
    }
    {
        let conn = rusqlite::Connection::open(&tampered_db).unwrap();
        conn.execute(
            "UPDATE audit_ledger SET actor = 'tampered' WHERE seq = 1",
            [],
        )
        .unwrap();
    }
    fs::set_permissions(&tampered_db, fs::Permissions::from_mode(0o444)).unwrap();
    let ro_tampered = AuditLedgerStore::open_readonly(&tampered_db).unwrap();
    let tampered_rep = ro_tampered.verify_chain().unwrap();
    assert!(!tampered_rep.ok);
    assert_eq!(tampered_rep.first_broken_seq, Some(1));
    drop(ro_tampered);
    fs::set_permissions(&tampered_db, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&events_db, fs::Permissions::from_mode(0o600)).unwrap();

    // Symlink target fails closed with POLICY_TAMPER_DETECTED.
    let sym_db = base.join("sym_events.sqlite");
    std::os::unix::fs::symlink(&events_db, &sym_db).unwrap();
    let sym_err = match AuditLedgerStore::open_readonly(&sym_db) {
        Ok(_) => panic!("symlinked events.sqlite must fail closed"),
        Err(e) => e.to_string(),
    };
    assert!(sym_err.contains("POLICY_TAMPER_DETECTED"), "{sym_err}");

    // 2. `events.sqlite` lacking `audit_ledger` table (e.g., telemetry-only DB) verifies OK with 0 entries.
    let no_table_db = base.join("telemetry_only.sqlite");
    {
        let conn = rusqlite::Connection::open(&no_table_db).unwrap();
        conn.execute("CREATE TABLE token_events (id INTEGER PRIMARY KEY)", [])
            .unwrap();
    }
    fs::set_permissions(&no_table_db, fs::Permissions::from_mode(0o444)).unwrap();
    let ro_empty = AuditLedgerStore::open_readonly(&no_table_db).unwrap();
    let empty_rep = ro_empty.verify_chain().unwrap();
    assert!(empty_rep.ok);
    assert_eq!(empty_rep.total_entries, 0);
    assert_eq!(empty_rep.head_seq, 0);
    assert_eq!(empty_rep.head_hash, GENESIS_AUDIT_HASH);
    assert!(ro_empty.list_entries(10).unwrap().is_empty());
    drop(ro_empty);
    fs::set_permissions(&no_table_db, fs::Permissions::from_mode(0o600)).unwrap();

    // 3. `audit revisions`: redacts title, body, AND change_reason on `local_only` rows and writes
    //    0 files when `.git/cortex/ws_cap.token` is absent!
    let ws = base.join("git-ws");
    fs::create_dir_all(&ws).unwrap();
    assert!(
        std::process::Command::new("git")
            .current_dir(&ws)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    let cortex_db = base.join("cortex.sqlite");
    let ns = crate::commands::common::compute_workspace_namespace_readonly(&ws);
    {
        let engine = CortexEngine::open(&cortex_db, None, None, None, 2).unwrap();
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "adr22".into(),
        };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "NODE-LOCAL-SECRET".into(),
                    namespace: ns.clone(),
                    node_type: NodeType::Decision,
                    title: "TOP_SECRET_TITLE_XYZ".into(),
                    body: "TOP_SECRET_BODY_XYZ".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-12-06T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-06T00:00:00Z".into(),
                },
                &att,
            )
            .unwrap();
        engine
            .deprecate_node_with_approval(
                "HITL-ADR22-1",
                "NODE-LOCAL-SECRET",
                "reviewer",
                "TOP_SECRET_REASON_XYZ",
                "2026-12-06T01:00:00Z",
            )
            .unwrap();
    }
    let token_path = ws.join(".git/cortex/ws_cap.token");
    assert!(
        !token_path.exists(),
        "ws_cap.token must not exist beforehand"
    );

    let admin_store = AdminReadStore::open(&cortex_db, None, Some(&ws)).unwrap();
    let revs = admin_store
        .list_entity_revisions_for_namespace(Some(&ns), None, true, 50)
        .unwrap();
    assert_eq!(revs.len(), 1);
    assert_eq!(revs[0].title_or_relation, REDACTED_LOCAL_ONLY_BODY);
    assert_eq!(revs[0].body_or_weight, REDACTED_LOCAL_ONLY_BODY);
    assert_eq!(revs[0].change_reason, REDACTED_LOCAL_ONLY_BODY);

    assert_eq!(
        run_audit_revisions_cli_impl(Some(ws.clone()), Some(cortex_db.clone()), None, 50, true),
        ExitCode::from(EXIT_OK)
    );
    assert_eq!(
        run_audit_revisions_cli_impl(Some(ws.clone()), Some(cortex_db), None, 50, false),
        ExitCode::from(EXIT_OK)
    );
    assert!(
        !ws.join(".git/cortex").exists(),
        "ADR-0022: audit revisions must write 0 files when .git/cortex/ws_cap.token is absent"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0022_binary_hardening_critic_egress_fails_closed_to_cloud_llm() {
    let base = temp_test_dir("adr22-critic");
    let ws = base.join("ws");
    fs::create_dir_all(ws.join(".cortex-pack")).unwrap();
    assert!(
        std::process::Command::new("git")
            .current_dir(&ws)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );

    // Without a verified `0600` `local_endpoint.json`, both unset AND `"strictly_local"` env
    // resolve fail-closed to `"cloud_llm"`.
    assert!(!crate::ipc::verify_local_endpoint_from_config(&ws));
    assert_eq!(
        crate::ipc::resolve_client_egress_mode(None, false),
        "cloud_llm"
    );
    assert_eq!(
        crate::ipc::resolve_client_egress_mode(Some("strictly_local"), false),
        "cloud_llm"
    );

    // When `policy.lock.json` locks `egress_mode = "strictly_local"` without verified local endpoint,
    // `run_critic_cli` MUST fail closed (`EXIT 78` / `POLICY_EGRESS_DENIED`) instead of promoting
    // egress back to `"strictly_local"`!
    let c = build_constitution_from_template(PolicyTemplateKind::Strict, Some("adr22-critic"));
    c.write_to_workspace_nofollow(&ws).unwrap();
    let controls = PolicyControls {
        egress_mode: "strictly_local".to_string(),
        ..PolicyControls::default()
    };
    let lock = compute_policy_lock(&ws, &controls, &[]).unwrap();
    write_policy_lock_nofollow(&ws, &lock).unwrap();

    let code = run_critic_cli(CriticArgs {
        workspace: Some(ws),
        diff: None,
        files: vec!["src/lib.rs".to_string()],
        packs_dir: None,
        candidates_json: None,
        synthesize_rule: None,
        db: Some(base.join("cortex.sqlite")),
        code_db: Some(base.join("cortex_code.sqlite")),
        json: true,
    });
    assert_eq!(
        code,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
        "critic with strictly_local lock and unverified endpoint must fail closed EXIT 78"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0022_verifier_hardening_all_six_bypass_classes_blocked() {
    let base = temp_test_dir("adr22-v4-regressions");
    let ws = base.join("ws");
    let home = base.join("home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("crates/cortex-cli/src")).unwrap();
    fs::create_dir_all(ws.join("crates/cortex-core/src")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(ws.join("docs/adr/ADR-0019.md"), "# ADR-0019\n").unwrap();
    fs::write(ws.join("crates/cortex-cli/src/lib.rs"), "// cli\n").unwrap();
    fs::write(ws.join("crates/cortex-core/src/lib.rs"), "// core\n").unwrap();

    // Finding #1-#6 exact repros + hardened adversarial variants MUST ALL DENY.
    let must_deny_cmds: &[&str] = &[
        // Finding #1: inline-script host delimiter truncation, variable/list splicing, bare vars
        r#"python3 -c "import subprocess; subprocess.run(['cortex', ('approve'), 'MUT-1'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', ('adr'), ('stamp')])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', ('rules'), ('pack'), ('install'), 'foo.pack'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'ci-check', ('--sarif-out'), '/tmp/x.sarif'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'scip', ('ingest')])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', ('policy'), ('reseal')])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', {'k':'approve'}['k']])""#,
        r#"python3 -c "import subprocess; c='cortex'; subprocess.run([c, 'approve', 'MUT-1'])""#,
        r#"python3 -c "import subprocess; a=['cortex','ci-check']; subprocess.run(a + ['--sarif-out', '/tmp/x'])""#,
        r#"node -e "const c='cortex'; require('child_process').execFileSync(c, ['approve', 'MUT-1'])""#,
        r#"node -e "require('child_process').execFileSync('cortex', [('approve'), 'MUT-1'])""#,
        r#"ruby -e "c='cortex'; system(c, 'approve', 'MUT-1')""#,
        r#"ruby -e "system('cortex', ('approve'), 'MUT-1')""#,
        r#"perl -e "my \$c='cortex'; system(\$c, 'approve', 'MUT-1')""#,
        r#"python3 -c "import subprocess; status='init'; subprocess.run(['cortex', status])""#,
        r#"python3 -c "import subprocess; p='/tmp/outside.md'; subprocess.run(['cortex', 'adr', 'lint', p])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'status'.replace('status','init')])""#,
        r#"python3 -c "import subprocess; x='approve'; f=lambda a: subprocess.run([a[0], x, 'MUT-1']); f(['cortex', 'status'])""#,
        r#"python3 -c "import os, subprocess; os.chdir('/tmp'); subprocess.run(['cortex', 'adr', 'lint', 'outside.md'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'adr', 'lint', 'outside.md'], cwd='/tmp')""#,
        r#"node -e "const status='init'; require('child_process').execFileSync('cortex', [status])""#,
        r#"ruby -e "status='init'; system('cortex', status)""#,
        // Finding #2: wrapper opt-arg `is_env_assign` bypass + `arch -d`/`-arch` + `env -a` + `script -F`
        "arch -e FOO=1 cortex approve",
        "arch -e FOO=1 -arch arm64 cortex approve",
        "sh -c 'arch -e FOO=1 cortex approve'",
        "arch -d FOO cortex approve",
        "arch -arm64 cortex approve",
        "env -a fake cortex approve",
        "env -S 'cortex approve MUT-1'",
        "script -F /dev/null cortex approve",
        "env -u FOO=1 cortex approve",
        "nice -n X=1 cortex approve",
        "sudo -u X=1 cortex approve",
        "timeout -k X=1 5 cortex approve",
        // Finding #3: inline-script workspace confinement on `adr lint` / `rules pack verify` / `critic`
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'adr', 'lint', '/tmp/outside.md'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'rules', 'pack', 'verify', '/tmp/outside.yml'])""#,
        r#"python3 -c "import os; os.system('cortex adr lint /tmp/outside.md')""#,
        r#"python3 -c "import os; os.system('cortex rules pack verify /tmp/outside.yml')""#,
        r#"node -e "require('child_process').execFileSync('cortex', ['adr', 'lint', '/tmp/outside.md'])""#,
        r#"ruby -e "system('cortex', 'adr', 'lint', '/tmp/outside.md')""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'adr', 'lint', '../outside.md'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'adr', 'lint', '.env'])""#,
        // Finding #4: dynamic `cortex` command word interpolation, globbing, and `$(...)` obfuscation
        "C=cortex; $C adr lint /tmp/outside.md",
        "C=cortex; $C adr lint docs/adr/ADR-0019.md",
        "$(echo cortex) adr lint /tmp/outside.md",
        "$(echo cortex) adr lint docs/adr/ADR-0019.md",
        "`echo cortex` adr lint /tmp/outside.md",
        "c?rtex adr lint /tmp/outside.md",
        r"$(printf '\143\157\162\164\145\170') ci-check --sarif-out /tmp/x.sarif",
        r"$(printf '\x63\x6f\x72\x74\x65\x78') ci-check --sarif-out /tmp/x",
        r"$(echo cor't'ex) adr lint /tmp/outside.md",
        r#"$(echo cor""tex) adr lint /tmp/outside.md"#,
        "$(echo cor)$(echo tex) ci-check --sarif-out /tmp/x",
        "$(echo cor)$(echo tex) adr lint /tmp/outside.md",
        "$(echo $BIN_NAME) critic --synthesize-rule b.json",
        "$(echo $BIN_NAME) scip --direct",
        "$(echo $BIN_NAME) ci-check --policy-approved",
        "$(echo $BIN_NAME) recall --verify-local-endpoint auth",
        "$(echo $BIN_NAME) audit verify --events-db /tmp/e.db",
        "$(echo $BIN_NAME) stats quality --metrics-file /tmp/m.jsonl",
        "$(echo $BIN_NAME) eval --ugate-corpus /tmp/c.json",
        "$(echo $BIN_NAME) adr lint /tmp/outside.md",
        // Finding #5: `critic --files` comma-delimited secret/external smuggling + `--candidates-json` & `--diff`
        "cortex critic --files src/lib.rs,.env",
        "cortex critic --files=src/lib.rs,.env",
        "cortex critic --files src/lib.rs,/etc/passwd",
        "cortex critic --files=src/lib.rs,/etc/passwd",
        "cortex critic --files src/lib.rs,/tmp/outside.rs",
        "cortex critic --files=src/lib.rs,/tmp/outside.rs",
        "cortex critic --candidates-json /tmp/outside.json",
        "cortex critic --candidates-json=/tmp/outside.json",
        "cortex critic --candidates-json .env",
        "cortex critic --diff /tmp/outside.diff",
        "cortex critic --diff=/tmp/outside.diff",
        "cortex critic --diff .env",
        "cortex critic --diff ../../etc/passwd",
        // Finding #6: persistent shell `exec` redirection + standalone `"-"` option termination
        "exec >/tmp/x; cortex adr audit",
        "exec 3>/tmp/x; cortex adr audit",
        "(exec >/tmp/x; cortex adr audit)",
        "exec > >(tee /tmp/x); cortex adr audit",
        "command exec >/tmp/x; cortex adr audit",
        "{ cortex adr audit; } >/tmp/x",
        "cortex adr lint - --json",
        "cortex adr lint -",
        "cortex rules pack verify -",
    ];
    for cmd in must_deny_cmds {
        let out = eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd }));
        assert_eq!(
            out.decision, "deny",
            "must deny regression cmd `{cmd}`, got {out:?}"
        );
    }

    // `run_workflow` + `manage_task(send_input)` coverage for Findings #1 and #3.
    for script in [
        "import subprocess; c = 'cortex'; subprocess.run([c, 'approve', 'MUT-1'])\n",
        "import subprocess; a = ['cortex', 'ci-check']; subprocess.run(a + ['--sarif-out', '/tmp/x'])\n",
        "import subprocess\nsubprocess.run(['cortex', ('approve'), 'MUT-1'])\n",
        "import subprocess\nsubprocess.run(['cortex', 'adr', 'lint', '/tmp/outside.md'])\n",
        "import os\nos.system('cortex adr lint /tmp/outside.md')\n",
        "import subprocess\nstatus = 'init'\nsubprocess.run(['cortex', status])\n",
    ] {
        let out = eval_agy(&ws, &home, "run_workflow", json!({ "Script": script }));
        assert_eq!(
            out.decision, "deny",
            "must deny run_workflow script `{script}`, got {out:?}"
        );
    }
    let mt_out = eval_agy(
        &ws,
        &home,
        "manage_task",
        json!({
            "Action": "send_input",
            "TaskId": "t-1",
            "Input": "python3 -c \"import subprocess; subprocess.run(['cortex', ('approve'), 'MUT-1'])\"\n"
        }),
    );
    assert_eq!(
        mt_out.decision, "deny",
        "must deny manage_task(send_input) bypass: {mt_out:?}"
    );

    // Positive controls MUST stay allowed with 0 false positives.
    for cmd in [
        "cortex adr lint docs/adr/ADR-0019.md",
        "cortex adr lint -- docs/adr/ADR-0019.md",
        "cortex critic --diff HEAD~1..HEAD",
        "cortex critic --diff main...HEAD",
        "cortex critic --diff origin/main..HEAD",
        "cortex critic --candidates-json '[]'",
        "cortex critic --candidates-json '[{\"file\":\"a.rs\"}]'",
        "cortex critic --files crates/cortex-cli/src/lib.rs,crates/cortex-core/src/lib.rs",
        "exec 2>&1; cortex adr audit",
        "exec 2>/dev/null; cortex adr audit",
        "$(which cargo) --version",
        "$(which git) status --short",
        "$(which python3) --help",
        "$(which brew) doctor",
        "$(which npm) audit",
        r#"python3 -c "open('target/release/cortex', 'rb').read(4)""#,
        r#"python3 -c "import os; os.stat('target/release/cortex')""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'status'])""#,
        r#"python3 -c "import os; os.system('cortex status')""#,
        "env -- cortex adr lint docs/adr/ADR-0019.md",
        "arch -arch arm64 cortex adr lint docs/adr/ADR-0019.md",
    ] {
        let out = eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd }));
        assert_eq!(
            out.decision, "allow",
            "must allow benign control `{cmd}`, got {out:?}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn df317_02_adr0022_help_parity_allow_deny_and_clap_verification() {
    let (base, ws, home) = make_ws("df317-02-help-parity");

    // 1. Verify Clap itself treats every newly permitted help form as pure read-only DisplayHelp,
    //    and `classify_cortex_cli_tokens` classifies every one as `ReadOnlySafe` (non-confined).
    let allow_help_token_seqs: &[&[&str]] = &[
        &["scip", "--help"],
        &["scip", "-h"],
        &["scip", "index", "--help"],
        &["scip", "index", "-h"],
        &["adr", "--help"],
        &["adr", "-h"],
        &["rules", "--help"],
        &["rules", "-h"],
        &["rules", "pack", "--help"],
        &["rules", "pack", "-h"],
        &["stats", "--help"],
        &["stats", "-h"],
        &["audit", "--help"],
        &["audit", "-h"],
    ];
    for &seq in allow_help_token_seqs {
        let mut argv = vec!["cortex"];
        argv.extend_from_slice(seq);
        let err = Cli::try_parse_from(&argv).expect_err(&format!(
            "Clap must exit with DisplayHelp on `{}`",
            argv.join(" ")
        ));
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::DisplayHelp,
            "expected DisplayHelp for `{}`, got {err:?}",
            argv.join(" ")
        );
        assert_eq!(
            classify_cortex_cli_tokens(seq),
            CortexCliClass::ReadOnlySafe {
                workspace_confined: false,
                pos_token_idx: None,
            },
            "DF-317-02 must classify {seq:?} as ReadOnlySafe"
        );
    }

    // 2. Exhaustive negative parity: EVERY MutatingForbidden leaf AND every all-forbidden parent
    //    group remains `MutatingForbidden` even when passed `-h` or `--help`.
    for &path in MUTATING_FORBIDDEN_CLI_PATHS {
        for flag in ["-h", "--help"] {
            let mut toks: Vec<&str> = path.to_vec();
            toks.push(flag);
            let cls = classify_cortex_cli_tokens(&toks);
            assert!(
                matches!(cls, CortexCliClass::MutatingForbidden(_)),
                "MutatingForbidden leaf with `{flag}` {toks:?} must remain MutatingForbidden, got {cls:?}"
            );
        }
    }
    for parent in [
        "service",
        "grant",
        "policy",
        "spec",
        "devcontainer",
        "relay",
        "sync",
        "outbox",
        "toolchain",
    ] {
        for flag in ["-h", "--help"] {
            let cls = classify_cortex_cli_tokens(&[parent, flag]);
            assert!(
                matches!(cls, CortexCliClass::MutatingForbidden(_)),
                "All-forbidden parent `{parent} {flag}` must remain MutatingForbidden, got {cls:?}"
            );
        }
    }

    // 3. Shell + inline-script ALLOW matrix for DF-317-02 help parity.
    let allow_cmds = [
        "cortex scip --help",
        "cortex scip -h",
        "cortex scip index --help",
        "cortex scip index -h",
        "cortex adr --help",
        "cortex adr -h",
        "cortex rules --help",
        "cortex rules -h",
        "cortex rules pack --help",
        "cortex rules pack -h",
        "cortex stats --help",
        "cortex stats -h",
        "cortex audit --help",
        "cortex audit -h",
        "cortex scip --help 2>&1",
        "cortex adr --help 2>/dev/null",
        "env -- cortex scip --help",
        "command -- cortex adr --help",
        "bash -c 'cortex rules pack --help'",
        r#"python3 -c "import os; os.system('cortex scip --help')""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'scip', 'index', '--help'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'adr', '--help'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'rules', 'pack', '--help'])""#,
        r#"python3 -c "import os; os.system('cortex stats --help')""#,
        r#"python3 -c "import os; os.system('cortex audit --help')""#,
    ];
    for cmd in allow_cmds {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd }));
        assert_eq!(
            dec.decision, "allow",
            "DF-317-02 ALLOW command `{cmd}` was denied: {dec:?}"
        );
    }

    // 4. Shell + inline-script DENY matrix: mutating help, compound bypasses, pre-flags,
    //    extra args, case tricks, redirections, dynamic expansions, and chained mutating cmds.
    let deny_cmds = [
        "cortex approve --help",
        "cortex approve -h",
        "cortex decide --help",
        "cortex reject --help",
        "cortex policy --help",
        "cortex policy -h",
        "cortex grant --help",
        "cortex grant -h",
        "cortex init --help",
        "cortex bootstrap --help",
        "cortex upgrade --help",
        "cortex service --help",
        "cortex calibrate --help",
        "cortex toolchain --help",
        "cortex outbox --help",
        "cortex serve --help",
        "cortex relay --help",
        "cortex orchestrate --help",
        "cortex tui --help",
        "cortex spec --help",
        "cortex adr stamp --help",
        "cortex adr stamp --no-db --help",
        "cortex adr stamp -h",
        "cortex adr veto --help",
        "cortex rules pack install --help",
        "cortex stats tokens --help",
        "cortex audit export --help",
        "cortex scip ingest --help",
        "cortex scip ingest -h",
        "cortex scip --help --direct",
        "cortex scip --direct --help",
        "cortex scip index --help --direct",
        "cortex scip index --direct --help",
        "cortex scip --help extra",
        "cortex scip index --help extra",
        "cortex scip --help ingest",
        "cortex scip --help --",
        "cortex scip --help -",
        "cortex scip --help=1",
        "cortex adr --help extra",
        "cortex adr --help lint",
        "cortex adr --help stamp",
        "cortex adr --help --json",
        "cortex rules --help lint",
        "cortex rules pack --help extra",
        "cortex rules pack --help verify",
        "cortex rules pack --help --allow-unsigned",
        "cortex stats --help quality",
        "cortex audit --help verify",
        "cortex --db /tmp/x scip --help",
        "cortex --db /tmp/x adr --help",
        "cortex -V scip --help",
        "cortex -V adr --help",
        "cortex --ast-grep scip --help",
        "cortex --ast-grep rules --help",
        "cortex -h scip --help",
        "cortex -h adr --help",
        "cortex SCIP --help",
        "cortex ADR --help",
        "cortex rules PACK --help",
        "cortex scip --help > /tmp/out",
        "cortex adr --help >> /tmp/out",
        "cortex rules --help >&3",
        "cortex stats --help <<< x",
        "exec >/tmp/out; cortex scip --help",
        "cortex scip --help; cortex approve MUT-1",
        "cortex adr --help && cortex adr stamp",
        "cortex scip $HELP_FLAG",
        "cortex adr $(echo --help)",
        "cortex scip `echo --help`",
        r#"python3 -c "import os; os.system('cortex approve --help')""#,
        r#"python3 -c "import os; os.system('cortex policy --help')""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'scip', 'ingest', '--help'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'scip', '--help', '--direct'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', 'adr', '--help', 'lint'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['cortex', '--db', '/tmp/x', 'scip', '--help'])""#,
    ];
    for cmd in deny_cmds {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd }));
        assert_eq!(
            dec.decision, "deny",
            "DF-317-02 DENY command `{cmd}` was allowed: {dec:?}"
        );
    }

    // 5. `run_workflow` & `manage_task(send_input)` parity for DF-317-02 DENY cases.
    for script in [
        "import subprocess\nsubprocess.run(['cortex', 'scip', '--help', '--direct'])\n",
        "import os\nos.system('cortex grant --help')\n",
    ] {
        let out = eval_agy(&ws, &home, "run_workflow", json!({ "Script": script }));
        assert_eq!(
            out.decision, "deny",
            "run_workflow must deny `{script}`, got {out:?}"
        );
    }
    for input in ["cortex approve --help\n", "cortex scip --help --direct\n"] {
        let out = eval_agy(
            &ws,
            &home,
            "manage_task",
            json!({ "Action": "send_input", "TaskId": "t-help", "Input": input }),
        );
        assert_eq!(
            out.decision, "deny",
            "manage_task(send_input) must deny `{input}`, got {out:?}"
        );
    }

    // 6. All 6 harnesses parity for DF-317-02 ALLOW & DENY help commands.
    let ws_str = ws.to_string_lossy().to_string();
    for cmd in [
        "cortex scip --help",
        "cortex scip index --help",
        "cortex adr --help",
        "cortex rules pack --help",
    ] {
        assert_eq!(
            eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd })).decision,
            "allow"
        );
        assert_eq!(
            evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            ),
            json!({}),
            "claude must pass through `{cmd}` with `{{}}`"
        );
        assert_eq!(
            evaluate_cursor_before_shell_json(
                &json!({ "cwd": ws_str, "command": cmd }),
                Some(&ws),
                Some(&home),
            )["permission"],
            "allow",
            "cursor must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::OpenCode,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "allow",
            "opencode must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::Pi,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "allow",
            "pi must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_before_tool_payload(
                &json!({ "cwd": ws_str, "tool_name": "run_shell_command", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "allow",
            "gemini-legacy must allow `{cmd}`"
        );
    }
    for cmd in [
        "cortex approve --help",
        "cortex scip ingest --help",
        "cortex scip --help --direct",
        "cortex --db /tmp/x scip --help",
    ] {
        assert_eq!(
            eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd })).decision,
            "deny"
        );
        assert_eq!(
            evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )["hookSpecificOutput"]["permissionDecision"],
            "deny",
            "claude must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_cursor_before_shell_json(
                &json!({ "cwd": ws_str, "command": cmd }),
                Some(&ws),
                Some(&home),
            )["permission"],
            "deny",
            "cursor must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::OpenCode,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "deny",
            "opencode must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::Pi,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "deny",
            "pi must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_before_tool_payload(
                &json!({ "cwd": ws_str, "tool_name": "run_shell_command", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "deny",
            "gemini-legacy must deny `{cmd}`"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr20261222_2b1aed_adr_health_readonly_allowlist_and_6harness_parity() {
    let base = temp_test_dir("adr-health-6h");
    let ws = base.join("ws");
    let home = base.join("home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(&home).unwrap();
    let ws_str = ws.to_string_lossy().to_string();

    let root = Cli::command();
    let health_node = find_clap_node(&root, &["adr", "health"])
        .expect("missing Clap node for `adr health`");
    assert!(health_node.get_all_aliases().next().is_none());
    for arg in health_node.get_arguments() {
        assert!(
            arg.get_all_aliases().is_none_or(|a| a.is_empty()),
            "`adr health` arg `{}` must not declare aliases",
            arg.get_id()
        );
    }

    for cmd in [
        "cortex adr health",
        "cortex adr health --json",
        "cortex adr health --strict",
        "cortex adr health --strict --json",
        "cortex adr health -h",
        "cortex adr health --help",
        "cortex adr health --json 2>&1",
    ] {
        assert_eq!(
            eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd })).decision,
            "allow",
            "agy must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            ),
            json!({}),
            "claude must pass through `{cmd}`"
        );
        assert_eq!(
            evaluate_cursor_before_shell_json(
                &json!({ "cwd": ws_str, "command": cmd }),
                Some(&ws),
                Some(&home),
            )["permission"],
            "allow",
            "cursor must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::OpenCode,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "allow",
            "opencode must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::Pi,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "allow",
            "pi must allow `{cmd}`"
        );
        assert_eq!(
            evaluate_before_tool_payload(
                &json!({ "cwd": ws_str, "tool_name": "run_shell_command", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "allow",
            "gemini-legacy must allow `{cmd}`"
        );
    }

    for cmd in [
        "cortex adr health --workspace /tmp",
        "cortex adr health --workspace=/tmp",
        "cortex adr health --db /tmp/x.sqlite",
        "cortex adr health --db=/tmp/x.sqlite",
        "cortex adr health docs/adr",
        "cortex adr health --",
        "cortex adr health -",
        "cortex adr health > /tmp/out.json",
        "cortex adr health $ARG",
        "cortex adr health --strict=true",
        "cortex adr healt",
        "cortex adr health --stric",
    ] {
        assert_eq!(
            eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd })).decision,
            "deny",
            "agy must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )["hookSpecificOutput"]["permissionDecision"],
            "deny",
            "claude must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_cursor_before_shell_json(
                &json!({ "cwd": ws_str, "command": cmd }),
                Some(&ws),
                Some(&home),
            )["permission"],
            "deny",
            "cursor must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::OpenCode,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "deny",
            "opencode must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_pre_tool_use_for_harness(
                HarnessId::Pi,
                &json!({ "cwd": ws_str, "toolName": "bash", "toolInput": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "deny",
            "pi must deny `{cmd}`"
        );
        assert_eq!(
            evaluate_before_tool_payload(
                &json!({ "cwd": ws_str, "tool_name": "run_shell_command", "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            )
            .decision,
            "deny",
            "gemini-legacy must deny `{cmd}`"
        );
    }

    let _ = fs::remove_dir_all(&base);
}


#[test]
fn adr20261226_dfbcab_cortex_lint_allow_and_deny_matrix() {
    let (base, ws, home) = make_ws("dfbcab-lint");

    for allowed_cmd in [
        "cortex lint",
        "cortex lint --json",
        "cortex lint --health",
        "cortex lint --diff",
        "cortex lint --diff --json",
        "cortex lint --all --strict --json",
        "cortex lint --only adr,rules",
        "cortex lint --only=health",
        "cortex lint --only adr --only rules --json",
        "cortex lint --only adr,rules,policy,health,diff,adr,rules,policy",
        "bash -c 'cortex lint --diff --json'",
        "python3 -c \"import subprocess; subprocess.run(['cortex', 'lint', '--diff', '--json'])\"",
    ] {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "command": allowed_cmd }));
        assert_eq!(
            dec.decision, "allow",
            "expected ALLOW for `{allowed_cmd}`, got {dec:?}"
        );
    }

    for denied_cmd in [
        "cortex lint --workspace /tmp",
        "cortex lint --db /tmp/cortex.sqlite",
        "cortex lint --only ../bad",
        "cortex lint --only adr,",
        "cortex lint --only ,adr",
        "cortex lint --only adr,,rules",
        "cortex lint --only ADR",
        "cortex lint --only adr,rules,policy,health,diff,adr,rules,policy,health",
        "cortex lint --only adr --only rules --only policy --only health --only diff --only adr --only rules --only policy --only health",
        "cortex lint --only adr --all",
        "cortex lint --only adr --health",
        "cortex lint --only adr --diff",
        "cortex lint src/lib.rs",
        "cortex lint --json > /tmp/out.json",
        "cortex lint --only $DOMAIN",
        "$(which cortex) lint --workspace /etc",
    ] {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "command": denied_cmd }));
        assert_eq!(
            dec.decision, "deny",
            "expected DENY for `{denied_cmd}`, got {dec:?}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}


#[test]
fn adr20261226_dfbcab_cortex_doctor_allow_and_deny_matrix() {
    let (base, ws, home) = make_ws("dfbcab-doctor");

    for allowed_cmd in [
        "cortex doctor",
        "cortex doctor --json",
        "cortex doctor --verbose",
        "cortex doctor --only env,governance",
        "cortex doctor --only=adr --json",
        "cortex doctor --only env --only harness --verbose",
        "cortex doctor --only env,harness,governance,adr,env,harness,governance,adr",
    ] {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "command": allowed_cmd }));
        assert_eq!(
            dec.decision, "allow",
            "expected ALLOW for `{allowed_cmd}`, got {dec:?}"
        );
    }

    for denied_cmd in [
        "cortex doctor --only unknown",
        "cortex doctor --only env,",
        "cortex doctor --only ,env",
        "cortex doctor --only env,,adr",
        "cortex doctor --only ENV",
        "cortex doctor --only env,harness,governance,adr,env,harness,governance,adr,env",
        "cortex doctor --workspace /tmp",
        "cortex doctor --cortex-home /tmp/ch",
        "cortex doctor --socket /tmp/d.sock",
        "cortex doctor extra-pos",
        "cortex doctor --json > /tmp/out.json",
    ] {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "command": denied_cmd }));
        assert_eq!(
            dec.decision, "deny",
            "expected DENY for `{denied_cmd}`, got {dec:?}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr20261226_deafc9_cortex_inbox_unconditional_deny_and_handoff_matrix() {
    let (base, ws, home) = make_ws("deafc9-inbox");

    for denied_cmd in [
        "cortex inbox",
        "cortex inbox --json",
        "cortex inbox --workspace /tmp",
        "cortex inbox --db /tmp/cortex.sqlite",
        "cortex inbox --cortex-home /tmp/ch",
        "CORTEX inbox",
        "c\"\"ortex inbox",
        "/usr/local/bin/cortex inbox --json",
        "bash -c 'cortex inbox'",
        "$(which cortex) inbox",
        "$(get_bin) inbox $VAR",
        "python3 -c \"import subprocess; subprocess.run(['cortex', 'inbox', '--json'])\"",
    ] {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "command": denied_cmd }));
        assert_eq!(
            dec.decision, "deny",
            "expected DENY for `{denied_cmd}`, got {dec:?}"
        );
        assert_eq!(dec.requires_human_tty, Some(true));
        assert_eq!(dec.blocked_by.as_deref(), Some("policy_tamper"));
    }

    // Verify exact structured handoff fields on direct `cortex inbox` and Tier-2 grant denials.
    let inbox_dec = eval_agy(&ws, &home, "run_command", json!({ "command": "cortex inbox" }));
    assert_eq!(inbox_dec.requires_human_tty, Some(true));
    assert_eq!(inbox_dec.blocked_by.as_deref(), Some("policy_tamper"));
    assert_eq!(
        inbox_dec.recommended_human_command.as_deref(),
        Some("cortex inbox")
    );

    // Verify deterministic structured handoff fields on Tier-2A, Tier-2B, and Tier-0 denials
    // independent of whether the test process runs inside an agent sandbox or host terminal.
    let tier2a_dec = crate::harnesses::guard_core_denials::deny_tier2a_required(
        "guard.path.protected-write",
        ".github/workflows/ci.yml",
        cortex_core::grants::GrantCapability::FsWrite,
    );
    assert_eq!(tier2a_dec.decision, "deny");
    assert_eq!(tier2a_dec.requires_human_tty, Some(true));
    assert_eq!(tier2a_dec.blocked_by.as_deref(), Some("tier2_grant_required"));
    assert_eq!(
        tier2a_dec.recommended_human_command.as_deref(),
        Some("cortex grant approve <REQUEST_ID>")
    );

    let tier2b_dec = crate::harnesses::guard_core_denials::deny_tier2b_file(
        "guard.path.secret-read",
        ".env",
        true,
    );
    assert_eq!(tier2b_dec.requires_human_tty, Some(true));
    assert_eq!(tier2b_dec.blocked_by.as_deref(), Some("tier2_grant_required"));
    assert_eq!(
        tier2b_dec.recommended_human_command.as_deref(),
        Some("cortex grant approve <REQUEST_ID> --ack-secret-risk")
    );

    let tier0_dec = crate::harnesses::guard_core_denials::deny_tier0_managed(
        "guard.path.managed-template",
        "AGENTS.md",
        "modified",
    );
    assert_eq!(tier0_dec.requires_human_tty, Some(true));
    assert_eq!(tier0_dec.blocked_by.as_deref(), Some("policy_tamper"));
    assert_eq!(
        tier0_dec.recommended_human_command.as_deref(),
        Some("cortex upgrade")
    );

    // Verify unconditional `cortex inbox` denial across ALL 6 supported harnesses.
    for harness in [
        HarnessId::Antigravity,
        HarnessId::Claude,
        HarnessId::Cursor,
        HarnessId::OpenCode,
        HarnessId::Pi,
        HarnessId::GeminiLegacy,
    ] {
        let dec = evaluate_pre_tool_use_for_harness(
            harness,
            &json!({
                "tool_name": "run_command",
                "tool_input": { "command": "cortex inbox --json" }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(
            dec.decision, "deny",
            "expected DENY for `cortex inbox` on {harness:?}, got {dec:?}"
        );
        assert_eq!(dec.requires_human_tty, Some(true));
        assert_eq!(dec.blocked_by.as_deref(), Some("policy_tamper"));
        assert_eq!(
            dec.recommended_human_command.as_deref(),
            Some("cortex inbox")
        );
    }

    // Diagnostic sentinel tokens and hidden plumbing commands must NEVER emit fake `cortex <sentinel>` commands.
    for sentinel in [
        "inline-script",
        "dynamic-arg",
        "redirection",
        "xargs",
        "Start-Process",
        "critic --files",
        "hook-agy",
        "--bogus",
    ] {
        let (req, blk, cmd) = crate::harnesses::guard_core_denials::infer_pre_tool_handoff(
            Some("guard.shell.governance-bypass"),
            Some(sentinel),
            "POLICY_TAMPER_DETECTED: agent shell bypass blocked",
        );
        assert_eq!(req, Some(true));
        assert_eq!(blk.as_deref(), Some("policy_tamper"));
        assert!(
            cmd.is_none(),
            "sentinel `{sentinel}` must not emit synthetic command `{cmd:?}`"
        );
    }

    // Tampered grant store and non-grantable Tier-2B directory denials must classify as `policy_tamper`.
    let dir_dec = crate::harnesses::guard_core_denials::deny_tier2b_dir(
        "guard.path.secret-dir",
        "~/.ssh",
    );
    assert_eq!(dir_dec.blocked_by.as_deref(), Some("policy_tamper"));
    assert!(dir_dec.recommended_human_command.is_none());

    let (req_t, blk_t, cmd_t) = crate::harnesses::guard_core_denials::infer_pre_tool_handoff(
        Some("guard.path.protected-write"),
        Some(".github/workflows/ci.yml"),
        "POLICY_TAMPER_DETECTED: TIER2_GRANTABLE (GRANT_STORE_TAMPERED: bad MAC)",
    );
    assert_eq!(req_t, Some(true));
    assert_eq!(blk_t.as_deref(), Some("policy_tamper"));
    assert_eq!(cmd_t.as_deref(), Some("cortex doctor --only governance"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn retired_duplicate_commands_stay_exit78_blocked_and_emit_canonical_handoffs() {
    let base = temp_test_dir("retired-handoffs");
    let ws = base.join("ws");
    let home = base.join("home");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&home).unwrap();

    let cases: &[(&str, Option<&str>)] = &[
        ("cortex bootstrap", Some("cortex init --target <harness>")),
        ("cortex bootstrap --target claude", Some("cortex init --target <harness>")),
        ("cortex bootstrap --help", Some("cortex init --target <harness>")),
        ("cortex --json bootstrap", Some("cortex init --target <harness>")),
        ("env -- cortex bootstrap --target all", Some("cortex init --target <harness>")),
        ("cortex adr revoke", Some("cortex adr review <UID> --deprecate")),
        ("cortex adr revoke ADR-0001 --reason x", Some("cortex adr review <UID> --deprecate")),
        ("cortex adr revoke --help", Some("cortex adr review <UID> --deprecate")),
        ("cortex critic --synthesize-rule b.json", Some("cortex synthesize-rule --bundle <PATH>")),
        ("cortex critic --synthesize-rule=b.json", Some("cortex synthesize-rule --bundle <PATH>")),
        ("cortex critic --synthesize-rule b.json --help", Some("cortex synthesize-rule --bundle <PATH>")),
        ("cortex critic --help --synthesize-rule b.json", Some("cortex synthesize-rule --bundle <PATH>")),
        ("cortex critic --synthesize-rule --help", Some("cortex synthesize-rule --bundle <PATH>")),
        // Substring-priority hijack payloads embedded in `--synthesize-rule=<payload>` MUST stay
        // `policy_tamper` + canonical `cortex synthesize-rule --bundle <PATH>`.
        ("cortex critic --synthesize-rule=TIER2_GRANTABLE", Some("cortex synthesize-rule --bundle <PATH>")),
        ("cortex critic --synthesize-rule=policy.lock.json", Some("cortex synthesize-rule --bundle <PATH>")),
        ("cortex critic --synthesize-rule=SelfCorroborationForbidden", Some("cortex synthesize-rule --bundle <PATH>")),
        ("cortex critic --synthesize-rule=TIER0_MANAGED_TEMPLATE", Some("cortex synthesize-rule --bundle <PATH>")),
        ("$(echo $BIN_NAME) critic --synthesize-rule b.json", None),
        (r#"python3 -c "import os; os.system('cortex adr revoke ADR-1 --reason x')""#, None),
    ];

    for (cmd, expected_handoff) in cases {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd }));
        assert_eq!(dec.decision, "deny", "expected DENY for `{cmd}`: {dec:?}");
        assert_eq!(dec.rule_id.as_deref(), Some("guard.shell.governance-bypass"));
        assert_eq!(dec.requires_human_tty, Some(true));
        assert_eq!(dec.blocked_by.as_deref(), Some("policy_tamper"));
        let reason = dec.reason.as_deref().unwrap_or("");
        if let Some(expected) = expected_handoff {
            assert_eq!(
                dec.recommended_human_command.as_deref(),
                Some(*expected),
                "unexpected recommended_human_command for `{cmd}`: {dec:?}"
            );
            assert!(
                reason.contains(*expected),
                "PreToolUse reason for `{cmd}` must name canonical replacement `{expected}`, got: {reason}"
            );
            assert!(
                !reason.contains("ask the human user to run `cortex bootstrap`")
                    && !reason.contains("ask the human user to run `cortex adr revoke`")
                    && !reason.contains("ask the human user to run `cortex critic --synthesize-rule"),
                "PreToolUse reason for `{cmd}` must never recommend a retired command: {reason}"
            );
        }
    }

    let _ = fs::remove_dir_all(&base);
}
