//! Closed-world host-language callee allowlist, bare-callee rebinding check, and stdlib
//! module/open call verifier split from `governance_bypass_rules.rs`.

#![forbid(unsafe_code)]

use super::exec_and_tail::{
    has_single_eq_in_statement, paren_call_followed_by_brace, split_any_quoted_literal,
    verify_open_call_tail_readonly,
};
use super::{
    ScannedHostCode, is_ident_byte, is_safe_node_fs_require_rhs, trim_host_ws, trim_host_ws_end,
};

/// Closed-world allowlist of pure read-only file-inspection, hashing, encoding, and formatting
/// callees permitted inside exempted inline host scripts (`Step 6` Round-4).
const ALLOWED_HOST_CALLEES: &[&str] = &[
    // File open/read (every `open(` is also structurally audited for literal path, no `|`, RO mode)
    "open",
    "read",
    "readline",
    "readlines",
    "read_bytes",
    "read_text",
    "close",
    "binread",
    "readfilesync",
    "readfile",
    // Stat & path metadata
    "path",
    "purepath",
    "posixpath",
    "stat",
    "lstat",
    "exists",
    "is_file",
    "resolve",
    "getsize",
    "isfile",
    "realpath",
    "abspath",
    "basename",
    "dirname",
    "statsync",
    "lstatsync",
    "existssync",
    "realpathsync",
    "size",
    "s_isreg",
    "s_islnk",
    "filemode",
    // Node `require` (strictly audited to `fs`/`crypto`/`path`, non-chained, non-destructured)
    "require",
    // In-memory streams, hashing, compression, encoding, JSON/struct decode
    "bytesio",
    "stringio",
    "sha256",
    "sha512",
    "sha1",
    "md5",
    "blake2b",
    "blake2s",
    "file_digest",
    "hexdigest",
    "digest",
    "update",
    "createhash",
    "b64encode",
    "b64decode",
    "hexlify",
    "unhexlify",
    "decompress",
    "crc32",
    "adler32",
    "unpack",
    "calcsize",
    "loads",
    "dumps",
    "parse",
    "stringify",
    // Pure built-ins, math, and output formatting
    "print",
    "puts",
    "p",
    "log",
    "len",
    "repr",
    "str",
    "bytes",
    "bytearray",
    "int",
    "float",
    "hex",
    "oct",
    "bin",
    "bool",
    "list",
    "tuple",
    "dict",
    "set",
    "sorted",
    "sum",
    "min",
    "max",
    "any",
    "all",
    "enumerate",
    "zip",
    "range",
    "round",
    "abs",
    "chr",
    "ord",
    "ceil",
    "floor",
    "log2",
    "log10",
    "sqrt",
    "decode",
    "encode",
    "strip",
    "lstrip",
    "rstrip",
    "split",
    "splitlines",
    "join",
    "startswith",
    "endswith",
    "count",
    "find",
    "index",
    "format",
    "lower",
    "upper",
    "tostring",
    "slice",
    "substring",
    "keys",
    "values",
    "items",
    "get",
];

/// Returns `true` if `ident` is rebound, declared, assigned, destructured, or aliased anywhere
/// in `code_only` (except the single exact Node.js `fs = require('fs'|'node:fs')` idiom).
pub(super) fn ident_is_rebound_in_host_code(scanned: &ScannedHostCode, ident: &str) -> bool {
    let code = &scanned.code_only;
    if scanned.raw_low.contains(&format!("['{ident}']"))
        || scanned.raw_low.contains(&format!("[\"{ident}\"]"))
    {
        return true;
    }
    for (pos, _) in code.match_indices(ident) {
        let left_ok = pos == 0 || !is_ident_byte(code.as_bytes()[pos - 1]);
        let after_pos = pos + ident.len();
        let right_ok = code
            .as_bytes()
            .get(after_pos)
            .copied()
            .is_none_or(|b| !is_ident_byte(b));
        if !left_ok || !right_ok {
            continue;
        }
        let before = trim_host_ws_end(&code[..pos]);
        let after = trim_host_ws(&code[after_pos..]);
        let after_raw = trim_host_ws(&scanned.raw_low[after_pos..]);
        let is_safe_fs_decl = ident == "fs"
            && after_raw
                .strip_prefix('=')
                .is_some_and(is_safe_node_fs_require_rhs);

        if before.ends_with('{') {
            return true;
        }
        let prev_word_start = before
            .bytes()
            .rposition(|b| !is_ident_byte(b))
            .map_or(0, |p| p + 1);
        let prev_word = &before[prev_word_start..];
        if matches!(
            prev_word,
            "as" | "for" | "def" | "class" | "function" | "module"
        ) {
            return true;
        }
        if matches!(prev_word, "const" | "let" | "var") && !is_safe_fs_decl {
            return true;
        }
        if let Some(after_eq) = after.strip_prefix('=')
            && !after_eq.starts_with('=')
            && !is_safe_fs_decl
        {
            return true;
        }
        if after.starts_with(':') || after.starts_with('}') {
            return true;
        }
        if let Some(after_comma) = after.strip_prefix(',')
            && has_single_eq_in_statement(after_comma)
        {
            return true;
        }
        if let Some(after_lparen) = after.strip_prefix('(')
            && paren_call_followed_by_brace(after_lparen)
        {
            return true;
        }
    }
    false
}

/// Strictly enforce closed-world callees, non-rebinding of every bare callee, no computed/chained
/// bracket dispatch, no Ruby/Perl parenless calls (quoted, ident, array, or block), allowlisted
/// member calls on EVERY importable stdlib module, and strictly read-only non-pipe `open(...)`
/// calls across the entire host script (`Step 6` Round-5).
pub(super) fn all_module_and_open_calls_are_strictly_readonly(
    raw_code: &str,
    scanned: &ScannedHostCode,
    api_low: &str,
) -> bool {
    let code = &scanned.code_only;
    let raw = &scanned.raw_low;

    // 1. Reject computed invocation `](`, curried invocation `)(`, chained indexing `][`, and
    //    computed indexing `expr[...(...)]` / `expr[[...]]` anywhere in `code_only`.
    for (pos, _) in code.match_indices(']') {
        let after = trim_host_ws(&code[pos + 1..]);
        if after.starts_with('(') || after.starts_with('[') {
            return false;
        }
    }
    for (pos, _) in code.match_indices(')') {
        if trim_host_ws(&code[pos + 1..]).starts_with('(') {
            return false;
        }
    }
    for (pos, _) in code.match_indices('[') {
        let before = trim_host_ws_end(&code[..pos]);
        let is_indexing = before
            .as_bytes()
            .last()
            .is_some_and(|&b| is_ident_byte(b) || matches!(b, b')' | b']'));
        if !is_indexing {
            continue;
        }
        // Inside an indexing expression `expr[...]`, allow ONLY simple literals/slices/identifiers —
        // reject nested `[` (`expr[[...]]`) and calls `(` (`expr[join(...)]`).
        let mut depth = 1usize;
        for b in code[pos + 1..].bytes() {
            match b {
                b'[' | b'(' => return false,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        if depth != 0 {
            return false;
        }
    }

    // 2. Closed-world callee allowlist: EVERY `<ident>(` (and Ruby `<ident>?(` / `<ident>!(`)
    //    invocation in `code_only` MUST name an allowlisted pure read-only callee, AND every bare
    //    (non-member) callee MUST NOT be rebound/assigned anywhere in the script (kills
    //    `const p = ...; p(...)` and `const log = ...; log(...)`).
    let is_in_import_stmt = |pos: usize| -> bool {
        let stmt_start = code[..pos].rfind([';', '\n']).map_or(0, |p| p + 1);
        let prefix = trim_host_ws(&code[stmt_start..pos]);
        prefix.starts_with("import ")
            || prefix.starts_with("import\t")
            || prefix.starts_with("from ")
            || prefix.starts_with("from\t")
    };
    for (pos, _) in code.match_indices('(') {
        let before = trim_host_ws_end(&code[..pos]);
        let Some(&last_b) = before.as_bytes().last() else {
            continue;
        };
        if matches!(last_b, b'?' | b'!') {
            let stem = &before[..before.len() - 1];
            let id_start = stem
                .bytes()
                .rposition(|b| !is_ident_byte(b))
                .map_or(0, |p| p + 1);
            let callee_with_punct = &before[id_start..];
            if callee_with_punct != "exist?" {
                return false;
            }
            continue;
        }
        if !is_ident_byte(last_b) {
            continue;
        }
        let id_start = before
            .bytes()
            .rposition(|b| !is_ident_byte(b))
            .map_or(0, |p| p + 1);
        let callee = &before[id_start..];
        if callee == "import" && is_in_import_stmt(pos) {
            continue;
        }
        if matches!(
            callee,
            "if" | "elif"
                | "while"
                | "for"
                | "return"
                | "not"
                | "and"
                | "or"
                | "in"
                | "assert"
                | "with"
                | "is"
        ) {
            continue;
        }
        if !ALLOWED_HOST_CALLEES.contains(&callee) {
            return false;
        }
        let is_member_call = trim_host_ws_end(&before[..id_start]).ends_with('.');
        if !is_member_call && ident_is_rebound_in_host_code(scanned, callee) {
            return false;
        }
    }

    // 3. Structurally eliminate ALL Ruby/Perl parenless calls:
    //    (a) `ident '...'` / `ident "..."` (quoted arg)
    //    (b) `word1 word2` (variable/identifier arg, e.g. `trap s, c`)
    //    (c) `ident [...]` (array arg) and `ident { ... }` (Ruby block arg, e.g. `at_exit { ... }`)
    const PARENLESS_PREFIX_KEYWORDS: &[&str] = &[
        "import", "from", "as", "with", "for", "in", "if", "elif", "else", "and", "or", "not",
        "is", "const", "let", "var", "return", "assert", "puts", "p", "print",
    ];
    const PARENLESS_INFIX_KEYWORDS: &[&str] = &[
        "import", "from", "as", "in", "and", "or", "is", "not", "if", "else",
    ];
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let w1_start = i;
        while i < bytes.len() && is_ident_byte(bytes[i]) {
            i += 1;
        }
        if i < bytes.len() && matches!(bytes[i], b'?' | b'!') {
            i += 1;
        }
        let word1 = &code[w1_start..i];
        let ws_start = i;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i == ws_start || i >= bytes.len() {
            continue;
        }
        let next_b = bytes[i];
        if next_b == b'{' {
            // Reject Ruby block calls like `at_exit { ... }` / `END { ... }` / `tap { ... }`.
            return false;
        }
        if matches!(next_b, b'\'' | b'"' | b'[') {
            if !PARENLESS_PREFIX_KEYWORDS.contains(&word1) {
                return false;
            }
            continue;
        }
        if next_b.is_ascii_alphabetic() || next_b == b'_' {
            let mut j = i;
            while j < bytes.len() && is_ident_byte(bytes[j]) {
                j += 1;
            }
            let word2 = &code[i..j];
            if !PARENLESS_PREFIX_KEYWORDS.contains(&word1)
                && !PARENLESS_INFIX_KEYWORDS.contains(&word2)
            {
                return false;
            }
        }
    }

    // 4. Enforce strict closed-world member allowlists on EVERY importable stdlib/runtime module.
    let check_module_members = |mod_ident: &str, allowed_prefixes: &[&str], allow_fs_decl: bool| -> bool {
        for (pos, _) in code.match_indices(mod_ident) {
            let left_ok = pos == 0 || !is_ident_byte(code.as_bytes()[pos - 1]);
            let after_pos = pos + mod_ident.len();
            let right_ok = code
                .as_bytes()
                .get(after_pos)
                .copied()
                .is_none_or(|b| !is_ident_byte(b));
            if !left_ok || !right_ok {
                continue;
            }
            if is_in_import_stmt(pos) {
                continue;
            }
            // Ignore attribute suffix like `x.file` unless preceded by non-dot.
            if pos > 0 && trim_host_ws_end(&code[..pos]).ends_with('.') {
                continue;
            }
            let after = trim_host_ws(&code[after_pos..]);
            if allow_fs_decl
                && trim_host_ws(&raw[after_pos..])
                    .strip_prefix('=')
                    .is_some_and(is_safe_node_fs_require_rhs)
            {
                continue;
            }
            let Some(after_dot) = after.strip_prefix('.').map(trim_host_ws) else {
                // Reject bare module aliasing (`o = os`, `f = fs`, `p = pathlib`, etc.).
                return false;
            };
            let ok = allowed_prefixes.iter().any(|pref| {
                after_dot
                    .strip_prefix(pref)
                    .is_some_and(|rest| trim_host_ws(rest).starts_with('('))
            });
            if !ok {
                return false;
            }
        }
        true
    };

    if !check_module_members(
        "os",
        &[
            "stat",
            "lstat",
            "path.getsize",
            "path.exists",
            "path.isfile",
            "path.realpath",
            "path.abspath",
            "path.basename",
            "path.dirname",
            "path.join",
        ],
        false,
    ) || !check_module_members("pathlib", &["path", "purepath", "posixpath"], false)
        || !check_module_members(
            "fs",
            &[
                "readfilesync",
                "readfile",
                "statsync",
                "lstatsync",
                "existssync",
                "realpathsync",
            ],
            true,
        )
        || !check_module_members("io", &["open", "bytesio", "stringio"], false)
        || !check_module_members(
            "hashlib",
            &[
                "sha256",
                "sha512",
                "sha1",
                "md5",
                "blake2b",
                "blake2s",
                "file_digest",
            ],
            false,
        )
        || !check_module_members("json", &["loads", "dumps"], false)
        || !check_module_members("struct", &["unpack", "calcsize"], false)
        || !check_module_members("zlib", &["decompress", "crc32", "adler32"], false)
        || !check_module_members("base64", &["b64encode", "b64decode"], false)
        || !check_module_members("binascii", &["hexlify", "unhexlify", "crc32"], false)
        || !check_module_members("stat", &["s_isreg", "s_islnk", "filemode"], false)
        || !check_module_members("math", &["ceil", "floor", "log2", "log10", "sqrt"], false)
        || ((raw_code.contains("File.") || api_low.starts_with("file."))
            && !check_module_members(
                "file",
                &["open", "read", "binread", "size", "stat", "exist?"],
                false,
            ))
    {
        return false;
    }

    // 5. Every `open` reference outside an import statement MUST be a parenthesized `open(...)`
    //    call (kills Perl/Ruby parenless `open my $fh, '-|', ...` and aliasing `f = open`), with
    //    either no receiver or an allowlisted receiver (`io.open`, `builtins.open`, `file.open`),
    //    taking a direct quoted literal path containing ZERO pipe/shell characters (`|` kills Ruby
    //    `Kernel#open('|...', 'r')` permanently!), and passing `verify_open_call_tail_readonly`.
    for (pos, _) in code.match_indices("open") {
        let left_ok = pos == 0 || !is_ident_byte(code.as_bytes()[pos - 1]);
        let after_pos = pos + 4;
        let right_ok = code
            .as_bytes()
            .get(after_pos)
            .copied()
            .is_none_or(|b| !is_ident_byte(b));
        if !left_ok || !right_ok {
            continue;
        }
        if is_in_import_stmt(pos) {
            continue;
        }
        let Some(after_lparen) = trim_host_ws(&raw[after_pos..]).strip_prefix('(') else {
            return false;
        };
        let before = trim_host_ws_end(&code[..pos]);
        if let Some(before_dot) = before.strip_suffix('.').map(trim_host_ws_end) {
            let recv_start = before_dot
                .bytes()
                .rposition(|b| !is_ident_byte(b))
                .map_or(0, |p| p + 1);
            let recv = &before_dot[recv_start..];
            if !matches!(recv, "io" | "builtins" | "file") {
                return false;
            }
        }
        let mut arg = trim_host_ws(after_lparen);
        if let Some(first) = arg.as_bytes().first().copied()
            && matches!(first, b'r' | b'b' | b'u')
            && arg
                .as_bytes()
                .get(1)
                .is_some_and(|b| matches!(b, b'\'' | b'"'))
        {
            arg = &arg[1..];
        }
        let Some((path_lit, after_path_lit)) = split_any_quoted_literal(arg) else {
            return false;
        };
        if path_lit.contains(['|', '\\', '\0', '\n', '\r', '$', '`']) {
            return false;
        }
        if !verify_open_call_tail_readonly(after_path_lit) {
            return false;
        }
    }
    true
}
