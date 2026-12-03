//! Closed-world read-only host-language (`python`, `node`, `ruby`, `perl`) inline-script
//! scanner & import/require verifier split from `governance_bypass_rules.rs`.

#![forbid(unsafe_code)]

mod calls;
mod exec_and_tail;

pub(in crate::harnesses::patch_shell_scan) use exec_and_tail::is_benign_host_readonly_file_api_call;
use exec_and_tail::strip_quoted_literal;

pub(super) fn trim_host_ws(s: &str) -> &str {
    s.trim_start_matches([' ', '\t', '\n', '\r'])
}

pub(super) fn trim_host_ws_end(s: &str) -> &str {
    s.trim_end_matches([' ', '\t', '\n', '\r'])
}

pub(super) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(super) struct ScannedHostCode {
    /// Lowercased raw script (identical length to `code_only`). Comments are NEVER masked — any
    /// `#`, `//`, or `/*` outside string literals fails closed (`None`) to eliminate Python `//`
    /// floor-division and JS/Ruby `/#/` / `/[/*]/...*/` lexer-confusion bypasses.
    pub(super) raw_low: String,
    /// Same byte length as `raw_low`; string literal interiors replaced with ASCII spaces.
    pub(super) code_only: String,
    /// `(quote_start_byte, quote_end_byte_exclusive, decoded_literal_content)` for every string literal.
    pub(super) literals: Vec<(usize, usize, String)>,
}

/// Lex `raw_low` into `code_only` (string literal interiors blanked) and exact string literal
/// spans. Fails closed (`None`) on unclosed quotes or ANY `#`, `//`, `/*`, or `<<` outside string
/// literals so comments, Python floor division `//`, JS/Ruby regex literals (`/#/`, `/[/*]/`),
/// and heredocs can NEVER hide or desync malicious code (`Step 6` Round-3).
pub(super) fn scan_host_code_structure(raw_low: &str) -> Option<ScannedHostCode> {
    let bytes = raw_low.as_bytes();
    let mut code_only = bytes.to_vec();
    let mut literals = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        // Fail closed on any `#`, `//`, `/*`, or `<<` outside string literals.
        if b == b'#'
            || (b == b'/' && matches!(bytes.get(i + 1), Some(b'/' | b'*')))
            || (b == b'<' && bytes.get(i + 1) == Some(&b'<'))
        {
            return None;
        }
        // String literal (`'...'`, `"..."`, `'''...'''`, `"""..."""`, `` `...` ``)
        if matches!(b, b'\'' | b'"' | b'`') {
            let quote = b;
            let q_start = i;
            let is_triple = matches!(quote, b'\'' | b'"')
                && bytes.get(i + 1) == Some(&quote)
                && bytes.get(i + 2) == Some(&quote);
            i += if is_triple { 3 } else { 1 };
            let content_start = i;
            let mut closed = false;
            let mut content = String::new();
            while i < bytes.len() {
                if is_triple {
                    if bytes[i] == quote
                        && bytes.get(i + 1) == Some(&quote)
                        && bytes.get(i + 2) == Some(&quote)
                    {
                        i += 3;
                        closed = true;
                        break;
                    }
                } else if bytes[i] == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let nxt_ch = raw_low[i + 1..].chars().next()?;
                    match nxt_ch {
                        'n' => content.push('\n'),
                        'r' => content.push('\r'),
                        't' => content.push('\t'),
                        '\\' | '\'' | '"' | '`' => content.push(nxt_ch),
                        _ => {
                            content.push('\\');
                            content.push(nxt_ch);
                        }
                    }
                    i += 1 + nxt_ch.len_utf8();
                } else {
                    let ch = raw_low[i..].chars().next()?;
                    content.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return None;
            }
            let content_end = i - if is_triple { 3 } else { 1 };
            for slot in &mut code_only[content_start..content_end] {
                *slot = b' ';
            }
            literals.push((q_start, i, content));
            continue;
        }
        i += 1;
    }
    Some(ScannedHostCode {
        raw_low: raw_low.to_string(),
        code_only: String::from_utf8(code_only).ok()?,
        literals,
    })
}

pub(super) fn is_safe_node_fs_require_rhs(raw_after_eq: &str) -> bool {
    let rhs = trim_host_ws(raw_after_eq);
    let Some(after_req) = rhs.strip_prefix("require") else {
        return false;
    };
    let Some(after_lparen) = trim_host_ws(after_req).strip_prefix('(') else {
        return false;
    };
    let arg = trim_host_ws(after_lparen);
    for allowed in ["fs", "node:fs"] {
        if let Some(after_lit) = strip_quoted_literal(arg, allowed)
            && trim_host_ws(after_lit).starts_with(')')
        {
            return true;
        }
    }
    false
}

pub(super) fn all_host_imports_and_requires_are_strictly_safe(scanned: &ScannedHostCode) -> bool {
    const SAFE_JS_MODULES: &[&str] = &[
        "fs",
        "node:fs",
        "crypto",
        "node:crypto",
        "path",
        "node:path",
    ];
    const SAFE_PY_IMPORT_MODULES: &[&str] = &[
        "os",
        "os.path",
        "pathlib",
        "hashlib",
        "io",
        "json",
        "struct",
        "zlib",
        "base64",
        "binascii",
        "stat",
        "math",
    ];
    const SAFE_PY_FROM_ITEMS: &[(&str, &[&str])] = &[
        ("pathlib", &["path", "purepath", "posixpath"]),
        (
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
        ),
        ("io", &["open", "bytesio", "stringio"]),
        (
            "os.path",
            &[
                "getsize",
                "exists",
                "isfile",
                "realpath",
                "abspath",
                "basename",
                "dirname",
                "join",
            ],
        ),
        ("stat", &["s_isreg", "s_islnk", "filemode"]),
        ("struct", &["unpack", "calcsize"]),
        ("json", &["loads", "dumps"]),
        ("zlib", &["decompress", "crc32", "adler32"]),
        ("base64", &["b64encode", "b64decode"]),
        ("binascii", &["hexlify", "unhexlify", "crc32"]),
        ("math", &["ceil", "floor", "log2", "log10", "sqrt"]),
    ];
    let code = &scanned.code_only;
    let raw = &scanned.raw_low;

    // 1. Every standalone `require` (JS `require(...)` or Ruby `require '...'`) MUST be an
    //    allowlisted `require('fs'|'node:fs'|'crypto'|'node:crypto'|'path'|'node:path')` call,
    //    NEVER chained (`require('fs').writeFileSync(...)`) and NEVER destructured
    //    (`const { writeFileSync } = require('fs')`).
    for (pos, _) in code.match_indices("require") {
        let left_ok = pos == 0 || !is_ident_byte(code.as_bytes()[pos - 1]);
        let after_pos = pos + 7;
        let right_ok = code
            .as_bytes()
            .get(after_pos)
            .copied()
            .is_none_or(|b| !is_ident_byte(b));
        if !left_ok || !right_ok {
            continue;
        }
        let Some(after_lparen) = trim_host_ws(&raw[after_pos..]).strip_prefix('(') else {
            return false;
        };
        let arg = trim_host_ws(after_lparen);
        let matched_after_rparen = SAFE_JS_MODULES.iter().find_map(|allowed| {
            let after_lit = strip_quoted_literal(arg, allowed)?;
            trim_host_ws(after_lit).strip_prefix(')').map(|tail| (*allowed, tail))
        });
        let Some((matched_mod, after_rparen)) = matched_after_rparen else {
            return false;
        };
        // Reject chained member access (`require('fs').writeFileSync(...)`).
        if trim_host_ws(after_rparen).starts_with(['.', '[']) {
            return false;
        }
        // For `fs`/`node:fs`, require simple non-destructured `fs = require('fs')` binding so
        // `check_module_members("fs", ...)` audits every call site.
        if matches!(matched_mod, "fs" | "node:fs") {
            let Some(before_eq) = trim_host_ws_end(&code[..pos])
                .strip_suffix('=')
                .map(trim_host_ws_end)
            else {
                return false;
            };
            let lhs_start = before_eq
                .bytes()
                .rposition(|b| !is_ident_byte(b))
                .map_or(0, |p| p + 1);
            if &before_eq[lhs_start..] != "fs" || before_eq[..lhs_start].ends_with('}') {
                return false;
            }
        }
    }

    // 2. Every standalone `from` (Python `from <mod> import <allowlisted_names>` or JS `import <mod> from '<mod>'`).
    for (pos, _) in code.match_indices("from") {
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
        let after_raw = trim_host_ws(&raw[after_pos..]);
        if after_raw.starts_with(['\'', '"']) {
            // JS ESM: ONLY default non-destructured `import fs|crypto|path from '<mod>'`
            // (rejects `import { writeFileSync } from 'fs'` and `import * as f from 'fs'`).
            let stmt_start = code[..pos].rfind([';', '\n']).map_or(0, |p| p + 1);
            let before_from = trim_host_ws_end(trim_host_ws(&code[stmt_start..pos]));
            let Some(imported_ident) = before_from
                .strip_prefix("import")
                .filter(|r| r.as_bytes().first().copied().is_some_and(|b| !is_ident_byte(b)))
                .map(|r| trim_host_ws_end(trim_host_ws(r)))
            else {
                return false;
            };
            let ok = SAFE_JS_MODULES.iter().any(|allowed| {
                let expected_ident = allowed.strip_prefix("node:").unwrap_or(allowed);
                imported_ident == expected_ident
                    && strip_quoted_literal(after_raw, allowed).is_some()
            });
            if !ok {
                return false;
            }
            continue;
        }
        // Python: `from <mod> import <names>` — BOTH module AND every imported symbol must be allowlisted
        // (blocks `from pathlib import os`, `from os.path import sys`, `from evil import open`).
        let mod_len = after_raw
            .bytes()
            .take_while(|&b| is_ident_byte(b) || b == b'.')
            .count();
        let mod_name = &after_raw[..mod_len];
        let rest = trim_host_ws(&after_raw[mod_len..]);
        if let Some(after_imp) = rest.strip_prefix("import")
            && after_imp
                .as_bytes()
                .first()
                .copied()
                .is_none_or(|b| !is_ident_byte(b))
        {
            let Some((_, allowed_names)) =
                SAFE_PY_FROM_ITEMS.iter().find(|(m, _)| *m == mod_name)
            else {
                return false;
            };
            let stmt_end = after_imp.find([';', '\n']).unwrap_or(after_imp.len());
            let names_slice = trim_host_ws(&after_imp[..stmt_end])
                .trim_start_matches('(')
                .trim_end_matches(')');
            let mut saw_name = false;
            for item in names_slice.split(',') {
                let name = trim_host_ws_end(trim_host_ws(item));
                if name.is_empty() {
                    continue;
                }
                if !allowed_names.contains(&name) {
                    return false;
                }
                saw_name = true;
            }
            if !saw_name {
                return false;
            }
        }
    }

    // 3. Every standalone `import` (Python `import <m1>, <m2>` or JS `import ... from '<mod>'`).
    for (pos, _) in code.match_indices("import") {
        let left_ok = pos == 0 || !is_ident_byte(code.as_bytes()[pos - 1]);
        let after_pos = pos + 6;
        let right_ok = code
            .as_bytes()
            .get(after_pos)
            .copied()
            .is_none_or(|b| !is_ident_byte(b));
        if !left_ok || !right_ok {
            continue;
        }
        let after_code = trim_host_ws(&code[after_pos..]);
        if after_code.starts_with('*') || after_code.starts_with('(') {
            return false;
        }
        // Skip Python `from <mod> import ...` (already validated in step 2).
        let stmt_start = code[..pos].rfind([';', '\n']).map_or(0, |p| p + 1);
        let stmt_prefix = trim_host_ws(&code[stmt_start..pos]);
        if stmt_prefix.starts_with("from")
            && stmt_prefix
                .as_bytes()
                .get(4)
                .copied()
                .is_none_or(|b| !is_ident_byte(b))
        {
            continue;
        }
        let stmt_end = after_code.find([';', '\n']).unwrap_or(after_code.len());
        let stmt_tail = &after_code[..stmt_end];
        // JS ESM `import ... from '...'` is validated in step 2; reject bare side-effect `import '...'`.
        if stmt_tail.contains(" from ") || stmt_tail.contains("\tfrom ") {
            continue;
        }
        if trim_host_ws(&raw[after_pos..]).starts_with(['\'', '"']) {
            return false;
        }
        // Python `import mod1, mod2` (forbid `import os as x` aliasing so module member checks hold).
        for item in stmt_tail.split(',') {
            let trimmed = trim_host_ws(item);
            let mod_len = trimmed
                .bytes()
                .take_while(|&b| is_ident_byte(b) || b == b'.')
                .count();
            let mod_name = &trimmed[..mod_len];
            if mod_name.is_empty()
                || !trim_host_ws(&trimmed[mod_len..]).is_empty()
                || !SAFE_PY_IMPORT_MODULES.contains(&mod_name)
            {
                return false;
            }
        }
    }
    true
}
