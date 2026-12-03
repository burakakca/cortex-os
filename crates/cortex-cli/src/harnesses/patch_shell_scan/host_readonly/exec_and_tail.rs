//! Script-wide dangerous execution/rebinding rejection and per-call read-only tail
//! verification split from `governance_bypass_rules.rs`.

#![forbid(unsafe_code)]

use super::super::governance_bypass_rules::is_forbidden_or_conditional_cortex_subcmd;
use super::calls::{all_module_and_open_calls_are_strictly_readonly, ident_is_rebound_in_host_code};
use super::{
    ScannedHostCode, all_host_imports_and_requires_are_strictly_safe, is_ident_byte,
    scan_host_code_structure, trim_host_ws, trim_host_ws_end,
};

pub(super) fn has_single_eq_in_statement(rest: &str) -> bool {
    let stmt_end = rest.find([';', '\n']).unwrap_or(rest.len());
    let bytes = &rest.as_bytes()[..stmt_end];
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'=' {
            let prev = idx.checked_sub(1).and_then(|p| bytes.get(p)).copied();
            let next = bytes.get(idx + 1).copied();
            if !matches!(prev, Some(b'=' | b'!' | b'<' | b'>')) && next != Some(b'=') {
                return true;
            }
        }
    }
    false
}

pub(super) fn paren_call_followed_by_brace(after_lparen: &str) -> bool {
    let mut depth = 1usize;
    for (idx, b) in after_lparen.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return trim_host_ws(&after_lparen[idx + 1..]).starts_with('{');
                }
            }
            b';' | b'\n' => return false,
            _ => {}
        }
    }
    false
}

/// Fail-closed script-wide guard rejecting execution primitives, reflection, dynamic `require`,
/// function/class/lambda/module definitions, wildcard imports, and ANY rebinding/aliasing of
/// either the method leaf or any receiver/module segment of `api_low` across ALL occurrences.
fn has_dangerous_host_exec_or_rebind(
    raw_code: &str,
    raw_code_low: &str,
    scanned: &ScannedHostCode,
    api_low: &str,
) -> bool {
    const DANGEROUS_PRIMITIVES: &[&str] = &[
        // Dynamic reflection / namespace / code execution / template interpolation
        "setattr",
        "getattr",
        "delattr",
        "attrgetter",
        "globals",
        "locals",
        "vars(",
        "importlib",
        "sys.modules",
        ".os.",
        ".sys.",
        ".subprocess",
        ".builtins",
        ".posix",
        ".shutil",
        ".pty",
        "exec(",
        "exec ",
        "eval(",
        "compile(",
        "ctypes",
        "cffi",
        "fiddle",
        "type(",
        "process.binding",
        "process.",
        "globalthis",
        "child_",
        "_process",
        "import(",
        "prototype",
        "constructor",
        "function(",
        "reflect.",
        "proxy(",
        "require_relative",
        "load(",
        "load ",
        "dofile",
        "runpy",
        "dlopen",
        "#{",
        "`",
        "%x",
        // Process / shell execution across Python, Node, Ruby, Perl
        "subprocess",
        "popen",
        "os.system",
        "system(",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "execl",
        "execlp",
        "execle",
        "execlpe",
        "posix_spawn",
        "spawnv",
        "spawnl",
        "spawnsync",
        "spawn(",
        "process.spawn",
        "child_process",
        "execsync",
        "execfile",
        "open3",
        "pty.",
        "fork(",
        "os.fork",
        "kernel.",
        "sh -c",
        "bash -c",
        "zsh -c",
        "net::",
        // Low-level FD / opener callbacks / mutating FS operations
        "opener",
        "os.open",
        "sysopen",
        "o_wronly",
        "o_rdwr",
        "o_trunc",
        "o_creat",
        "o_append",
        "unlink",
        "rmdir",
        "os.remove",
        "chmod",
        "chown",
        "rename",
        "replace(",
        "shutil",
        "write_bytes",
        "write_text",
        ".write",
        ".truncate",
        ".unlink",
        ".rmdir",
        ".chmod",
        ".chown",
        ".rename",
        ".replace",
        ".symlink",
        ".hardlink",
        ".touch(",
        ".mkdir(",
        "fs.write",
        "fs.append",
        "fs.unlink",
        "fs.rm",
        "fs.chmod",
        "fs.open",
        "writefilesync",
        "writefile",
        "appendfile",
        "truncatesync",
        "opensync",
        "rmsync",
        "cpsync",
        "copyfilesync",
        "linksync",
        "symlinksync",
        "file.write",
        "file.delete",
        "file.unlink",
    ];
    let code = &scanned.code_only;
    // Strict ASCII-only code outside string literals kills PEP 3131 NFKC Unicode identifier smuggling
    // (`ｏｓ.ｓｙｓｔｅｍ`, `ｅｘｅｃ`) permanently while preserving UTF-8 inside string literals.
    if !code.is_ascii() {
        return true;
    }
    if DANGEROUS_PRIMITIVES
        .iter()
        .any(|needle| raw_code_low.contains(needle))
    {
        return true;
    }
    if !all_host_imports_and_requires_are_strictly_safe(scanned)
        || !all_module_and_open_calls_are_strictly_readonly(raw_code, scanned, api_low)
    {
        return true;
    }
    // Reject JS arrow functions `=>`, backslash line-continuation smuggling, decorators/Perl-Ruby
    // sigils (`@`, `$`), private/dunder attributes (`._`, `__` incl. inside strings for `.format()`),
    // and Ruby `%x`/`%q`/`%w`/`%r` sigil literals outside strings.
    if code.contains("=>")
        || code.contains('\\')
        || code.contains("._")
        || code.contains("__")
        || raw_code_low.contains("__")
        || code.contains(['@', '$'])
        || code
            .match_indices('%')
            .any(|(p, _)| code.as_bytes().get(p + 1).is_some_and(u8::is_ascii_alphabetic))
    {
        return true;
    }
    // Reject ANY function/class/lambda/module definitions, dynamic dispatch, reflection, or
    // process/shell execution keywords across Python, Node.js, Ruby, and Perl.
    for kw in [
        "def",
        "class",
        "lambda",
        "function",
        "module",
        "exec",
        "eval",
        "system",
        "spawn",
        "popen",
        "open3",
        "qx",
        "readpipe",
        "syscall",
        "pty",
        "fork",
        "use",
        "global",
        "globalthis",
        "window",
        "self",
        "this",
        "arguments",
        "trap",
        "at_exit",
        "signal",
        "set_trace_func",
        "tracepoint",
        "settimeout",
        "setinterval",
        "setimmediate",
        "queuemicrotask",
        "send",
        "public_send",
        "instance_eval",
        "class_eval",
        "module_eval",
        "instance_exec",
        "class_exec",
        "module_exec",
        "define_method",
        "define_singleton_method",
        "const_set",
        "const_get",
        "method",
        "public_method",
        "binding",
        "autoload",
        "include",
        "extend",
        "prepend",
        "refine",
        "new",
        "call",
        "apply",
        "bind",
        "reflect",
        "proxy",
        "kernel",
        "process",
        "object",
        "basicobject",
        "fiddle",
        "marshal",
        "pickle",
        "subprocess",
        "child_process",
        "runpy",
        "load",
    ] {
        for (pos, _) in code.match_indices(kw) {
            let left_ok = pos == 0 || !is_ident_byte(code.as_bytes()[pos - 1]);
            let right_ok = code
                .as_bytes()
                .get(pos + kw.len())
                .copied()
                .is_none_or(|b| !is_ident_byte(b));
            if left_ok && right_ok {
                return true;
            }
        }
    }
    // Check ALL occurrences of EVERY segment (receiver modules AND method leaf) + `console` for rebinding.
    for ident in api_low
        .split('.')
        .filter(|s| !s.is_empty())
        .chain(std::iter::once("console"))
    {
        if ident_is_rebound_in_host_code(scanned, ident) {
            return true;
        }
    }
    false
}

pub(super) fn strip_quoted_literal<'a>(s: &'a str, expected: &str) -> Option<&'a str> {
    let quote = s.as_bytes().first().copied().filter(|b| matches!(b, b'\'' | b'"'))?;
    let after = s[1..].strip_prefix(expected)?;
    (after.as_bytes().first().copied() == Some(quote)).then_some(&after[1..])
}

pub(super) fn split_any_quoted_literal(s: &str) -> Option<(&str, &str)> {
    if s.starts_with("'''") || s.starts_with("\"\"\"") {
        return None;
    }
    let bytes = s.as_bytes();
    let quote = bytes.first().copied().filter(|b| matches!(b, b'\'' | b'"'))?;
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let nxt_ch = s[i + 1..].chars().next()?;
            i += 1 + nxt_ch.len_utf8();
            continue;
        }
        if bytes[i] == quote {
            return Some((&s[1..i], &s[i + 1..]));
        }
        i += 1;
    }
    None
}

fn strip_any_quoted_literal(s: &str) -> Option<&str> {
    split_any_quoted_literal(s).map(|(_, after)| after)
}

fn tail_calls_mutating_handle_method(after_rparen: &str) -> bool {
    let trimmed = trim_host_ws(after_rparen);
    trimmed.starts_with(".write")
        || trimmed.starts_with(".truncate")
        || trimmed.starts_with(".unlink")
        || trimmed.starts_with(".chmod")
        || trimmed.starts_with(".rename")
        || trimmed.starts_with(".replace")
}

/// Extract the exact host API call name immediately preceding a string literal at `q_start`
/// (`<api_name>(<optional r/b/u><quote>`). Returns `None` for list literals (`open(['...'])`),
/// f-strings (`f'...'`), bare tokens, or non-call expressions.
fn extract_preceding_host_api(comment_masked: &str, q_start: usize) -> Option<&str> {
    let mut before = &comment_masked[..q_start];
    // Allow non-interpolating Python string prefixes (`r`, `b`, `u`) immediately before the quote.
    if let Some(&last) = before.as_bytes().last()
        && matches!(last, b'r' | b'b' | b'u')
        && before
            .as_bytes()
            .get(before.len().saturating_sub(2))
            .is_none_or(|&p| !is_ident_byte(p))
    {
        before = &before[..before.len() - 1];
    }
    let before_lparen = trim_host_ws_end(before).strip_suffix('(')?;
    let before_api = trim_host_ws_end(before_lparen);
    let api_start = before_api
        .bytes()
        .rposition(|b| !(is_ident_byte(b) || b == b'.'))
        .map_or(0, |p| p + 1);
    let api = &before_api[api_start..];
    (!api.is_empty() && !api.starts_with('.') && !api.ends_with('.')).then_some(api)
}

fn is_supported_readonly_host_api(api_low: &str) -> bool {
    matches!(
        api_low,
        "open"
            | "io.open"
            | "builtins.open"
            | "file.open"
            | "path"
            | "pathlib.path"
            | "fs.readfilesync"
            | "fs.readfile"
            | "os.stat"
            | "os.lstat"
            | "os.path.getsize"
            | "os.path.exists"
            | "os.path.isfile"
            | "os.path.realpath"
            | "file.read"
            | "file.binread"
            | "file.size"
            | "file.stat"
            | "fs.statsync"
            | "fs.lstatsync"
            | "fs.existssync"
            | "hashlib.file_digest"
    )
}

pub(super) fn verify_open_call_tail_readonly(tail: &str) -> bool {
    let is_ro_open_mode = |m: &str| matches!(m, "r" | "rb" | "rt" | "br" | "tr" | "u" | "ru");
    let rest = trim_host_ws(tail);
    // Case 1: omitted mode (`open('.../cortex')`) -> defaults strictly to `'r'`.
    if let Some(after_rparen) = rest.strip_prefix(')') {
        return !tail_calls_mutating_handle_method(after_rparen);
    }
    let Some(after_comma) = rest.strip_prefix(',').map(trim_host_ws) else {
        return false;
    };
    // Trailing comma with omitted mode (`open('.../cortex',)`)
    if let Some(after_rparen) = after_comma.strip_prefix(')') {
        return !tail_calls_mutating_handle_method(after_rparen);
    }
    // Case 2: explicit positional or `mode=` read-only mode literal.
    let mode_arg = if let Some(after_kw) = after_comma.strip_prefix("mode") {
        let after_eq = trim_host_ws(after_kw);
        let Some(rhs) = after_eq.strip_prefix('=') else {
            return false;
        };
        trim_host_ws(rhs)
    } else {
        after_comma
    };
    let mut matched_after_mode: Option<&str> = None;
    for mode in ["rb", "rt", "br", "tr", "ru", "r", "u"] {
        if is_ro_open_mode(mode)
            && let Some(after_lit) = strip_quoted_literal(mode_arg, mode)
        {
            matched_after_mode = Some(after_lit);
            break;
        }
    }
    let Some(mut cur) = matched_after_mode.map(trim_host_ws) else {
        return false;
    };
    // Strictly allow ONLY benign read-only text kwargs (`encoding`, `errors`, `newline`) with
    // literal values up to `)`. Rejects `opener=...`, positional args like `, 0`, and callables!
    for _ in 0..4 {
        let Some(after_next_comma) = cur.strip_prefix(',').map(trim_host_ws) else {
            break;
        };
        if after_next_comma.starts_with(')') {
            cur = after_next_comma;
            break;
        }
        let mut kw_matched = None;
        for kw in ["encoding", "errors", "newline"] {
            if let Some(after_kw) = after_next_comma.strip_prefix(kw)
                && after_kw
                    .as_bytes()
                    .first()
                    .copied()
                    .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'='))
            {
                let Some(rhs) = trim_host_ws(after_kw).strip_prefix('=').map(trim_host_ws) else {
                    return false;
                };
                if let Some(after_lit) = strip_any_quoted_literal(rhs) {
                    kw_matched = Some(trim_host_ws(after_lit));
                } else if let Some(after_none) = rhs.strip_prefix("none")
                    && after_none
                        .as_bytes()
                        .first()
                        .copied()
                        .is_none_or(|b| !is_ident_byte(b))
                {
                    kw_matched = Some(trim_host_ws(after_none));
                }
                break;
            }
        }
        let Some(next_cur) = kw_matched else {
            return false;
        };
        cur = next_cur;
    }
    cur.strip_prefix(')')
        .is_some_and(|after_rparen| !tail_calls_mutating_handle_method(after_rparen))
}

fn verify_host_call_tail_readonly(api_low: &str, tail: &str) -> bool {
    let rest = trim_host_ws(tail);
    match api_low {
        "open" | "io.open" | "builtins.open" | "file.open" => verify_open_call_tail_readonly(rest),
        "path" | "pathlib.path" => {
            let after_rparen = rest
                .strip_prefix(')')
                .or_else(|| {
                    rest.strip_prefix(',')
                        .and_then(|s| trim_host_ws(s).strip_prefix(')'))
                })
                .map(trim_host_ws);
            let Some(after) = after_rparen else {
                return false;
            };
            const RO_METHODS: &[&str] = &[
                ".read_bytes",
                ".read_text",
                ".stat",
                ".lstat",
                ".exists",
                ".is_file",
                ".resolve",
            ];
            const RO_ATTRS: &[&str] = &[".name", ".suffix", ".parent"];
            if RO_METHODS.iter().any(|m| {
                after
                    .strip_prefix(m)
                    .is_some_and(|r| trim_host_ws(r).starts_with('('))
            }) {
                let stmt_end = after.find([';', '\n']).unwrap_or(after.len());
                let chain = &after[..stmt_end];
                return !tail_calls_mutating_handle_method(chain)
                    && !chain.contains(".open(")
                    && !chain.contains(".write")
                    && !chain.contains(".unlink")
                    && !chain.contains(".chmod")
                    && !chain.contains(".rename")
                    && !chain.contains(".replace");
            }
            RO_ATTRS.iter().any(|a| {
                after.strip_prefix(a).is_some_and(|r| {
                    r.as_bytes()
                        .first()
                        .copied()
                        .is_none_or(|b| !is_ident_byte(b))
                })
            })
        }
        "fs.readfilesync" | "fs.readfile" => {
            if rest.starts_with(')') {
                return true;
            }
            let Some(after_comma) = rest.strip_prefix(',').map(trim_host_ws) else {
                return false;
            };
            ["utf8", "utf-8", "ascii", "latin1", "hex", "base64", "binary"]
                .iter()
                .any(|enc| {
                    strip_quoted_literal(after_comma, enc)
                        .is_some_and(|r| trim_host_ws(r).starts_with(')'))
                })
        }
        "os.stat"
        | "os.lstat"
        | "os.path.getsize"
        | "os.path.exists"
        | "os.path.isfile"
        | "os.path.realpath"
        | "file.read"
        | "file.binread"
        | "file.size"
        | "file.stat"
        | "fs.statsync"
        | "fs.lstatsync"
        | "fs.existssync" => rest.starts_with(')'),
        "hashlib.file_digest" => {
            let Some(after_comma) = rest.strip_prefix(',').map(trim_host_ws) else {
                return false;
            };
            [
                "sha256", "sha512", "sha1", "md5", "blake2b", "blake2s", "sha3_256", "sha3_512",
            ]
            .iter()
            .any(|alg| {
                strip_quoted_literal(after_comma, alg)
                    .is_some_and(|r| trim_host_ws(r).starts_with(')'))
            })
        }
        _ => false,
    }
}

/// Returns `true` ONLY when EVERY occurrence of `tok` inside host-language inline code
/// (`python3 -c`, `node -e`, `ruby -e`, etc.) is unambiguously a direct, non-rebound, strictly
/// read-only file/stat API call (e.g. `open('target/release/cortex', 'rb')`,
/// `Path('target/release/cortex').stat()`, `fs.readFileSync('target/release/cortex', 'utf8')`) —
/// NEVER in shell command position, NEVER on list arguments or `opener=` callbacks, NEVER on
/// write modes or `.write()` chains, NEVER with comments/string-literals spoofing another call,
/// NEVER on rebound/aliased APIs or receivers, and NEVER in scripts containing exec/definition
/// primitives (`Step 6`).
pub(in crate::harnesses::patch_shell_scan) fn is_benign_host_readonly_file_api_call(
    raw_code: &str,
    subtokens: &[(String, bool)],
    idx: usize,
    sub_low: &str,
) -> bool {
    if idx == 0 {
        return false;
    }
    let tok = &subtokens[idx].0;
    // Must be an explicit file path (`target/release/cortex`, `./cortex`, `/path/cortex`), not bare `cortex`.
    if !tok.contains('/') {
        return false;
    }
    if is_forbidden_or_conditional_cortex_subcmd(sub_low)
        || sub_low.contains(['$', '`', ';', '|', '&'])
    {
        return false;
    }
    let prev_low = subtokens[idx - 1].0.to_ascii_lowercase();
    if !is_supported_readonly_host_api(&prev_low) {
        return false;
    }
    let raw_low = raw_code.to_ascii_lowercase();
    let Some(scanned) = scan_host_code_structure(&raw_low) else {
        return false;
    };
    let tok_low = tok.to_ascii_lowercase();
    // Reject if the path appears as bare unquoted code outside string literals.
    if scanned.code_only.contains(&tok_low) {
        return false;
    }
    // Check script-wide exec/definition/rebind/import/member guard for `prev_low`.
    if has_dangerous_host_exec_or_rebind(raw_code, &raw_low, &scanned, &prev_low) {
        return false;
    }
    // Universal verification + exact subtoken <-> literal count parity:
    // EVERY string literal mentioning `tok_low` MUST equal `tok_low` exactly and sit directly
    // inside a verified read-only host file/stat call, and their count MUST match `subtokens`.
    let subtoken_tok_occurrences = subtokens
        .iter()
        .filter(|(t, _)| t.to_ascii_lowercase().contains(&tok_low))
        .count();
    let mut matched_occurrences = 0usize;
    for (q_start, q_end, content) in &scanned.literals {
        if !content.contains(&tok_low) {
            continue;
        }
        if content != &tok_low {
            return false;
        }
        let Some(call_api) = extract_preceding_host_api(&scanned.raw_low, *q_start) else {
            return false;
        };
        if !is_supported_readonly_host_api(call_api) {
            return false;
        }
        if call_api != prev_low
            && has_dangerous_host_exec_or_rebind(raw_code, &raw_low, &scanned, call_api)
        {
            return false;
        }
        if !verify_host_call_tail_readonly(call_api, &scanned.raw_low[*q_end..]) {
            return false;
        }
        matched_occurrences += 1;
    }
    matched_occurrences > 0 && matched_occurrences == subtoken_tok_occurrences
}
