//! Workspace-root recursive secret-dump and search-tool (`grep`/`rg`/`ag`/`ack`/`fd`/`find`/
//! `tar`/`zip`/`7z`/`rsync`) sweep scanners (`H2`, `ADR-0014` §4, `P0.3`).

#![forbid(unsafe_code)]

use super::cmd_classifier::{ArgRole, CmdMeta, CommandCursor, cmd_base_lower, is_grep_cmd};
use super::cmd_flag_rules::detect_unsafe_ro_indirect_flag;
use super::protected_targets::{ScanIntent, ShellTargetHit};
use super::shell_lexer::{ParsedShell, ShellWord};
use super::shell_quotes::is_long_abbrev;
use super::wrappers::unwrap_command_wrappers;
use crate::harnesses::path_policy::{PathContext, is_workspace_root_or_sweep_root_ctx};

/// Detect unrestricted recursive workspace-root secret dumps (`grep -rn "" .`, `rg -uuu "" .`,
/// `rg --no-ignore --hidden`, `ag -u`, `fd -HI`, `find . -exec cat`, `tar`/`zip` archiving `.`)
/// while sparing targeted subdirectory searches (`rg foo src/`, `grep -rn bar crates/`) and
/// safe single-negated `find` exclusions (`find . -not -path '*/.git*'`, `find . ! -name '.env*'`)
/// (`H2`, `ADR-0014` §4, `DF-Q1`).
pub(super) fn check_workspace_root_sweep(
    parsed: &ParsedShell,
    metas: &[CmdMeta],
    ctx: &PathContext<'_>,
) -> Vec<ShellTargetHit> {
    let mut by_cmd: Vec<Vec<&ShellWord>> = vec![Vec::new(); metas.len()];
    for w in &parsed.words {
        if !w.is_fd_dup
            && !w.is_redir_target
            && !w.is_env_assign
            && !w.is_herestring_operand
            && let Some(bucket) = by_cmd.get_mut(w.cmd_idx)
        {
            bucket.push(w);
        }
    }

    let mut hits = Vec::new();
    let mut extra_find_hits: Vec<ShellTargetHit> = Vec::new();
    let mut push_sweep = |tok: &str| {
        let hit = ShellTargetHit {
            rule_id: "guard.shell.workspace-root-sweep",
            matched_token: tok.to_string(),
            intent: ScanIntent::ReadOnly,
            non_grantable_reason: Some("workspace_root_secret_sweep"),
            is_dir_target: false,
        };
        if !hits.contains(&hit) {
            hits.push(hit);
        }
    };

    for (cmd_idx, words) in by_cmd.iter().enumerate() {
        if words.is_empty() {
            continue;
        }
        let unwrap = unwrap_command_wrappers(words, |_| {});
        if unwrap.cmd_pos >= words.len() {
            continue;
        }
        let cmd_word = words[unwrap.cmd_pos];
        let base = cmd_base_lower(&cmd_word.assembled);
        let args = &words[unwrap.cmd_pos + 1..];
        let meta = &metas[cmd_idx];

        if let Some(reason_tag) = meta.unsafe_ro_indirect_flag.or_else(|| detect_unsafe_ro_indirect_flag(&base, args)) {
            extra_find_hits.push(ShellTargetHit {
                rule_id: "guard.shell.protected-target",
                matched_token: format!("{base} ({reason_tag})"),
                intent: ScanIntent::WriteOrExec,
                non_grantable_reason: Some(reason_tag),
                is_dir_target: false,
            });
        }

        if is_grep_cmd(&base) {
            let mut cursor = CommandCursor::new();
            cursor.enter_cmd_pos(base.clone());
            let mut path_ops: Vec<&str> = Vec::new();
            let mut saw_dd = false;
            for w in args {
                if !saw_dd && w.assembled == "--" {
                    saw_dd = true;
                    let _ = cursor.classify_arg(w, meta, false, &[], false);
                    continue;
                }
                let role = cursor.classify_arg(w, meta, false, &[], false);
                if matches!(role, ArgRole::Operand)
                    && (saw_dd || !w.assembled.starts_with('-'))
                {
                    path_ops.push(w.assembled.as_str());
                }
            }
            let risky_grep = if base == "rg" {
                cursor.is_unrestricted_rg()
            } else {
                cursor.is_recursive_grep()
            };
            if risky_grep {
                if path_ops.is_empty() {
                    push_sweep(".");
                } else {
                    for op in path_ops {
                        if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                            push_sweep(op);
                        }
                    }
                }
            }
            continue;
        }

        if matches!(base.as_str(), "ag" | "ack") {
            let mut unrestricted = false;
            let mut path_ops: Vec<&str> = Vec::new();
            let mut saw_pat = false;
            let mut saw_dd = false;
            for w in args {
                let t = w.assembled.as_str();
                if !saw_dd && t == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd && t.starts_with('-') {
                    if matches!(
                        t,
                        "--unrestricted"
                            | "--hidden"
                            | "--skip-vcs-ignores"
                            | "--all-types"
                            | "--search-files"
                    ) || (!t.starts_with("--") && t[1..].bytes().any(|b| matches!(b, b'u' | b'a')))
                    {
                        unrestricted = true;
                    }
                    continue;
                }
                if !saw_pat {
                    saw_pat = true;
                } else {
                    path_ops.push(t);
                }
            }
            if unrestricted {
                if path_ops.is_empty() {
                    push_sweep(".");
                } else {
                    for op in path_ops {
                        if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                            push_sweep(op);
                        }
                    }
                }
            }
            continue;
        }

        if matches!(base.as_str(), "fd" | "fdfind") {
            let mut hidden_or_no_ignore = false;
            let mut has_exec = meta.pipe_has_reader_or_xargs;
            let mut path_ops: Vec<&str> = Vec::new();
            let mut saw_pat = false;
            let mut saw_dd = false;
            let mut skip_next = false;
            for w in args {
                let t = w.assembled.as_str();
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if !saw_dd && t == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd && t.starts_with('-') {
                    if matches!(
                        t,
                        "--hidden" | "--no-ignore" | "--no-ignore-vcs" | "--unrestricted"
                    ) || (!t.starts_with("--")
                        && t[1..].bytes().any(|b| matches!(b, b'H' | b'I' | b'u')))
                    {
                        hidden_or_no_ignore = true;
                    }
                    if matches!(t, "-x" | "-X" | "--exec" | "--exec-batch") {
                        has_exec = true;
                        break;
                    }
                    if matches!(
                        t,
                        "-e" | "--extension"
                            | "-t"
                            | "--type"
                            | "-d"
                            | "--max-depth"
                            | "-E"
                            | "--exclude"
                    ) {
                        skip_next = true;
                    }
                    continue;
                }
                if !saw_pat {
                    saw_pat = true;
                } else {
                    path_ops.push(t);
                }
            }
            if hidden_or_no_ignore && has_exec {
                if path_ops.is_empty() {
                    push_sweep(".");
                } else {
                    for op in path_ops {
                        if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                            push_sweep(op);
                        }
                    }
                }
            }
            continue;
        }

        if base == "find" {
            scan_find_command(args, meta, ctx, &mut extra_find_hits, &mut push_sweep);
            continue;
        }

        if base == "tar" {
            let mut creating = false;
            let mut skip_next = false;
            let mut path_ops: Vec<&str> = Vec::new();
            for (idx, w) in args.iter().enumerate() {
                let t = w.assembled.as_str();
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if t == "--create" || is_long_abbrev(t, "--create", 3) {
                    creating = true;
                    continue;
                }
                if t.starts_with("--") {
                    if matches!(t, "--file" | "--directory" | "--exclude" | "--exclude-from") {
                        skip_next = true;
                    }
                    continue;
                }
                if t.starts_with('-') && t.len() >= 2 {
                    let rest = &t[1..];
                    if rest.bytes().any(|b| b == b'c') {
                        creating = true;
                    }
                    if rest
                        .as_bytes()
                        .last()
                        .is_some_and(|&b| matches!(b, b'f' | b'C'))
                    {
                        skip_next = true;
                    }
                    continue;
                }
                if idx == 0
                    && !t.contains('/')
                    && t.bytes().all(|b| b.is_ascii_alphabetic())
                    && t.contains('c')
                {
                    creating = true;
                    if t.contains('f') {
                        skip_next = true;
                    }
                    continue;
                }
                path_ops.push(t);
            }
            if creating {
                for op in path_ops {
                    if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                        push_sweep(op);
                    }
                }
            }
            continue;
        }

        if matches!(base.as_str(), "zip" | "7z" | "7za" | "rsync") {
            let mut skip_next = false;
            let mut saw_dd = false;
            let mut positional: Vec<&str> = Vec::new();
            for w in args {
                let t = w.assembled.as_str();
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if !saw_dd && t == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd && t.starts_with('-') && t != "-" {
                    if (base == "zip" && matches!(t, "-x" | "-i" | "-b"))
                        || (base == "rsync"
                            && matches!(
                                t,
                                "-e" | "--rsh"
                                    | "--exclude"
                                    | "--exclude-from"
                                    | "--include"
                            ))
                    {
                        skip_next = true;
                    }
                    continue;
                }
                positional.push(t);
            }
            let src_ops: &[&str] = match base.as_str() {
                "zip" => positional.get(1..).unwrap_or(&[]),
                "7z" | "7za" => {
                    if positional.first().copied() == Some("a") {
                        positional.get(2..).unwrap_or(&[])
                    } else {
                        &[]
                    }
                }
                "rsync" => {
                    if positional.len() >= 2 {
                        &positional[..positional.len() - 1]
                    } else {
                        &[]
                    }
                }
                _ => &[],
            };
            for op in src_ops {
                if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                    push_sweep(op);
                }
            }
        }
    }

    drop(push_sweep);
    for h in extra_find_hits {
        if !hits.contains(&h) {
            hits.push(h);
        }
    }
    hits
}

/// Inspect a `find` command for symlink traversal, secret-targeted predicates, and exec/pipe sweeps.
///
/// Permits ONLY direct, single, un-nested `-not` / `!` negations on `-name`/`-iname`/`-path`/
/// `-ipath`/`-wholename`/`-iwholename` when there are no grouping parens, no `-o`/`-or`, no
/// `-exec`, no `-L`/`-H`/`-follow`, and no reader/xargs pipe (`DF-Q1`, `P0.3`).
fn scan_find_command(
    args: &[&ShellWord],
    meta: &CmdMeta,
    ctx: &PathContext<'_>,
    extra_find_hits: &mut Vec<ShellTargetHit>,
    push_sweep: &mut impl FnMut(&str),
) {
    if meta.has_find_symlink_follow {
        extra_find_hits.push(ShellTargetHit {
            rule_id: "guard.shell.protected-target",
            matched_token: "find -L/-H/-follow".to_string(),
            intent: ScanIntent::WriteOrExec,
            non_grantable_reason: Some("find_symlink_follow"),
            is_dir_target: false,
        });
    }

    let has_grouping_or_or = args.iter().any(|w| {
        let low = w.assembled.to_ascii_lowercase();
        matches!(low.as_str(), "(" | ")" | "\\(" | "\\)" | "-o" | "-or")
    });
    let safe_negation_context = !has_grouping_or_or
        && !meta.has_find_symlink_follow
        && !meta.has_find_exec
        && !meta.pipe_has_reader_or_xargs;

    let mut expect_pattern = false;
    let mut pattern_is_safely_negated = false;
    let mut expect_regex = false;
    let mut consecutive_negations = 0usize;

    for w in args {
        let t = w.assembled.as_str();
        if expect_pattern {
            expect_pattern = false;
            let was_negated = pattern_is_safely_negated;
            pattern_is_safely_negated = false;
            consecutive_negations = 0;
            if !was_negated && super::deobfuscate::is_secret_targeted_glob_pattern(t) {
                extra_find_hits.push(ShellTargetHit {
                    rule_id: "guard.search.secret-sweep",
                    matched_token: t.to_string(),
                    intent: ScanIntent::ReadOnly,
                    non_grantable_reason: Some("secret_search_pattern"),
                    is_dir_target: false,
                });
            }
            continue;
        }
        if expect_regex {
            expect_regex = false;
            consecutive_negations = 0;
            let cleaned = t.replace("\\.", ".").replace(".*", "*");
            let low_t = t.to_ascii_lowercase();
            if super::deobfuscate::is_secret_targeted_glob_pattern(&cleaned)
                || low_t.contains(".env")
                || low_t.contains("id_rsa")
                || low_t.contains("id_ed25519")
                || low_t.contains("credentials")
                || low_t.contains(".pem")
                || low_t.contains(".key")
            {
                extra_find_hits.push(ShellTargetHit {
                    rule_id: "guard.search.secret-sweep",
                    matched_token: t.to_string(),
                    intent: ScanIntent::ReadOnly,
                    non_grantable_reason: Some("secret_search_pattern"),
                    is_dir_target: false,
                });
            }
            continue;
        }

        let low = t.to_ascii_lowercase();
        if matches!(low.as_str(), "!" | "-not") {
            consecutive_negations = consecutive_negations.saturating_add(1);
            continue;
        }
        if matches!(
            low.as_str(),
            "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename"
        ) {
            expect_pattern = true;
            pattern_is_safely_negated = safe_negation_context && consecutive_negations == 1;
            consecutive_negations = 0;
        } else if matches!(low.as_str(), "-regex" | "-iregex") {
            expect_regex = true;
            consecutive_negations = 0;
        } else {
            consecutive_negations = 0;
        }
    }

    if meta.has_find_exec || meta.pipe_has_reader_or_xargs {
        let mut roots: Vec<&str> = Vec::new();
        for w in args {
            let t = w.assembled.as_str();
            if t.starts_with('-') || matches!(t, "(" | ")" | "!" | ",") {
                break;
            }
            roots.push(t);
        }
        if roots.is_empty() {
            push_sweep(".");
        } else {
            for r in roots {
                if meta.pipe_has_reader_or_xargs || is_workspace_root_or_sweep_root_ctx(r, ctx) {
                    push_sweep(r);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::protected_targets::scan_shell_targets_and_checks;
    use super::super::shell_lexer::parse_shell_command;
    use crate::harnesses::path_policy::PathContext;
    use std::path::Path;

    fn has_any_block(cmd: &str) -> bool {
        let ctx = PathContext::new(Path::new("/tmp/ws-find-p03"), None);
        let parsed = parse_shell_command(cmd);
        let res = scan_shell_targets_and_checks(&parsed, &ctx);
        !res.target_hits.is_empty() || res.target_hits_overflow
    }

    #[test]
    fn p03_find_not_path_allows_single_negated_exclusions_and_blocks_all_bypasses() {
        // Benign single un-nested exclusions (DF-Q1 fix)
        assert!(!has_any_block("find . -maxdepth 3 -not -path '*/.git*'"));
        assert!(!has_any_block("find . ! -name '.env*'"));
        assert!(!has_any_block(
            "find . -maxdepth 3 -not -path '*/.git*' -not -path '*/target*'"
        ));

        // Adversarial bypasses MUST fail closed!
        assert!(has_any_block("find . -not -not -name '.env*'"), "double negation must block");
        assert!(has_any_block("find . ! ! -path '*/.git*'"), "double bang negation must block");
        assert!(has_any_block("find . ! \\( ! -name '.env*' \\)"), "grouped double negation must block");
        assert!(has_any_block("find . -not -path '*/.git*' -o -name '.env*'"), "disjunction must block");
        assert!(has_any_block("find . -not -path '*/.git*' -name '.env*'"), "unnegated second predicate must block");
        assert!(has_any_block("find . -not -path '*/.git*' -exec cat {} +"), "-exec sweep must block");
        assert!(has_any_block("find . -not -path '*/.git*' | xargs cat"), "xargs pipe must block");
        assert!(has_any_block("find -L . -not -path '*/.git*'"), "-L symlink follow must block");
    }
}
