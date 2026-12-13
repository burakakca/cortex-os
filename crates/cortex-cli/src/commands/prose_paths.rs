//! Conservative, zero-DB, `O_NOFOLLOW`-verified workspace-relative file-path extraction from
//! prompt prose for non-destructive (`BoostOnly`) fallback `active_paths`.
//!
//! Lexical filtering and secret-path rejection ALWAYS run before any filesystem syscall so pure
//! prose prompts incur zero syscalls and sensitive paths (`.env*`, keys, `.git/**`, Tier-1B/2B
//! secrets) never become an existence oracle.

#![forbid(unsafe_code)]

use cortex_core::fs_safe::{open_read_nofollow, verify_no_symlink_chain_full};
use cortex_core::grants::{GrantTier, OperationKind, classify_raw_rel_segments_for_op};
use cortex_core::util::strip_file_uri_prefix;
use cortex_core::{PathGlobScopeMode, RepoPathPolicy};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Maximum number of prose-extracted fallback active paths emitted per recall request.
pub(crate) const MAX_PROSE_ACTIVE_PATHS: usize = 16;
/// Maximum prefix of prompt prose scanned to keep hook latency strictly bounded (`< 1 ms`).
const MAX_PROSE_SCAN_BYTES: usize = 8_192;
/// Hard ceiling on total `lstat`/`open(O_NOFOLLOW)` probe attempts per prompt.
const MAX_PROSE_STAT_PROBES: usize = 32;
/// Maximum byte length of any single candidate path token.
const MAX_CANDIDATE_PATH_BYTES: usize = 512;
/// Maximum slash-delimited path segments allowed on prose candidates (bounds per-probe `lstat` work).
const MAX_PROSE_PATH_SEGMENTS: usize = 24;

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut i = max_bytes;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn contains_forbidden_prose_path_chars(raw: &str) -> bool {
    raw.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

/// Strip outer prose wrappers while preserving leading `.` (so dotfiles like `.github/...` and
/// `.env` stay intact for lexical secret gating) and stripping a single trailing sentence `.`
/// only when it is not part of `..`, `/.`, or `\.`.
fn trim_prose_path_wrappers(raw: &str) -> &str {
    let mut s = raw;
    loop {
        let prev = s;
        s = s
            .trim_start_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '`' | '\'' | '"' | ',' | ';'
                        | '!' | '?' | '*'
                )
            })
            .trim_end_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '`' | '\'' | '"' | ',' | ';'
                        | '!' | '?' | '*' | ':'
                )
            });
        if let Some(before) = s.strip_suffix('.')
            && !before.ends_with('.')
            && !before.ends_with('/')
            && !before.ends_with('\\')
        {
            s = before;
        }
        if s == prev {
            break;
        }
    }
    s
}

/// Strip optional trailing `#L<digits>(-L<digits>)?` and `:<digits>(:<digits>)?` suffixes
/// without disturbing `::` or arbitrary colons.
fn strip_line_col_suffix(raw: &str) -> &str {
    let mut s = raw;
    if let Some((base, anchor)) = s.rsplit_once('#')
        && !base.is_empty()
        && let Some(rest) = anchor.strip_prefix('L')
    {
        let valid_anchor = match rest.split_once("-L") {
            Some((a, b)) => {
                !a.is_empty()
                    && !b.is_empty()
                    && a.bytes().all(|x| x.is_ascii_digit())
                    && b.bytes().all(|x| x.is_ascii_digit())
            }
            None => !rest.is_empty() && rest.bytes().all(|x| x.is_ascii_digit()),
        };
        if valid_anchor {
            s = base;
        }
    }
    // Strip up to two trailing `:<digits>` segments (`:line` or `:line:col`).
    for _ in 0..2 {
        if let Some((base, num)) = s.rsplit_once(':')
            && !base.is_empty()
            && !base.ends_with(':')
            && !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit())
        {
            s = base;
        } else {
            break;
        }
    }
    s
}

/// Lexical secret-path gate executed BEFORE any filesystem `lstat`/`open` call:
/// - Rejects absolute paths, Windows drive prefixes, > 24 segments, any `.git`/`.azure` segment,
///   any `.env`/`.env.*`/`*.jks`/`credentials*`/`id_rsa*`/`id_ed25519*` leaf.
/// - Reuses `classify_raw_rel_segments_for_op(..., OperationKind::Read)` to reject Tier-1B
///   internal tokens/keys, Tier-2B secrets (`*.pem`, `*.key`, `.ssh`, `.aws`, etc.), `..`,
///   forbidden terminal chars, and confusable homoglyphs while allowing read-permitted
///   governance files (`_genesis/constitution.yaml`, `toolchains.lock.json`, `policy.lock.json`).
pub(crate) fn is_prose_secret_rel_path(rel_path: &str) -> bool {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CANDIDATE_PATH_BYTES {
        return true;
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
    {
        return true;
    }
    if contains_forbidden_prose_path_chars(trimmed) {
        return true;
    }
    let norm = trimmed.replace('\\', "/");
    let segs: Vec<&str> = norm.split('/').collect();
    if segs.is_empty()
        || segs.len() > MAX_PROSE_PATH_SEGMENTS
        || segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return true;
    }
    if segs
        .iter()
        .any(|s| s.eq_ignore_ascii_case(".git") || s.eq_ignore_ascii_case(".azure"))
    {
        return true;
    }
    if let Some(leaf) = segs.last() {
        let leaf_low = leaf.to_ascii_lowercase();
        if leaf_low == ".env"
            || leaf_low.starts_with(".env.")
            || leaf_low.ends_with(".jks")
            || leaf_low == "credentials"
            || leaf_low.starts_with("credentials.")
            || leaf_low.starts_with("id_rsa")
            || leaf_low.starts_with("id_ed25519")
        {
            return true;
        }
    }
    classify_raw_rel_segments_for_op(
        &norm,
        &[],
        &RepoPathPolicy::empty(),
        OperationKind::Read,
    ) != GrantTier::NormalWorkspace
}

fn has_path_like_shape(rel: &str) -> bool {
    if rel.contains('/') {
        let mut segs = rel.split('/');
        let last = segs.next_back().unwrap_or("");
        return !last.is_empty()
            && last.chars().any(|c| c.is_alphanumeric())
            && !rel.starts_with('/')
            && !rel.ends_with('/');
    }
    // Single-segment filename (e.g. `Cargo.toml`, `policy.lock.json`, `README.md`): require a
    // non-empty alphanumeric stem and an extension of `1..=10` ASCII alnum chars containing at
    // least one ASCII letter (skips `v3.19.1`, `0.84`, `e.g.`, and plain prose words -> 0 syscalls).
    let Some((stem, ext)) = rel.rsplit_once('.') else {
        return false;
    };
    let stem_clean = stem.trim_start_matches('.');
    !stem_clean.is_empty()
        && stem_clean.chars().any(|c| c.is_alphanumeric())
        && (1..=10).contains(&ext.len())
        && ext.bytes().any(|b| b.is_ascii_alphabetic())
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        && (stem_clean.chars().count() >= 2 || ext.len() >= 2)
}

fn lexically_normalize_prose_candidate(
    raw_token: &str,
    effective_ws: &Path,
    ws_canon_cache: &mut Option<Option<std::path::PathBuf>>,
) -> Option<String> {
    let trimmed = strip_line_col_suffix(trim_prose_path_wrappers(raw_token));
    if trimmed.is_empty() || trimmed.len() > MAX_CANDIDATE_PATH_BYTES {
        return None;
    }
    if contains_forbidden_prose_path_chars(trimmed) {
        return None;
    }
    if trimmed.contains("::") {
        return None;
    }
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.contains("%2e")
        || lowered.contains("%2f")
        || lowered.contains("%5c")
        || lowered.contains("%00")
    {
        return None;
    }
    if trimmed.contains('*')
        || trimmed.contains('?')
        || trimmed.contains('$')
        || trimmed.contains('|')
        || trimmed.contains('&')
        || trimmed.contains('<')
        || trimmed.contains('>')
    {
        return None;
    }
    if trimmed.starts_with('~') || trimmed.starts_with("\\\\") {
        return None;
    }
    let unprefixed = if trimmed.contains("://") {
        if lowered.starts_with("file://") {
            strip_file_uri_prefix(trimmed)
        } else {
            return None;
        }
    } else {
        trimmed
    };
    // Reject git SCP URLs (`git@github.com:org/repo.git`) and Windows drive letters (`C:\...`).
    if unprefixed.contains('@') && unprefixed.contains(':') {
        return None;
    }
    if unprefixed.len() >= 2
        && unprefixed.as_bytes()[0].is_ascii_alphabetic()
        && unprefixed.as_bytes()[1] == b':'
    {
        return None;
    }

    let slash_norm = unprefixed.replace('\\', "/");
    if slash_norm.split('/').any(|seg| seg == "..") {
        return None;
    }

    let rel_str = if Path::new(&slash_norm).is_absolute() {
        let p = Path::new(&slash_norm);
        if let Ok(rel) = p.strip_prefix(effective_ws) {
            rel.to_string_lossy().replace('\\', "/")
        } else {
            let ws_canon_opt =
                ws_canon_cache.get_or_insert_with(|| verified_canonical_workspace_root(effective_ws));
            let ws_canon = ws_canon_opt.as_ref()?;
            p.strip_prefix(ws_canon)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/")
        }
    } else {
        slash_norm
    };

    let mut clean = rel_str.as_str();
    while let Some(rest) = clean.strip_prefix("./") {
        clean = rest;
    }
    clean = clean.trim_matches('/');
    if clean.is_empty() || clean == "." || clean.split('/').any(|s| s.is_empty() || s == "." || s == "..") {
        return None;
    }
    if !has_path_like_shape(clean) {
        return None;
    }
    if is_prose_secret_rel_path(clean) {
        return None;
    }
    Some(clean.to_string())
}

/// Fast lexical precheck before acquiring `cortex_code.sqlite`: returns `false` on pure prose,
/// chatter, decimals (`0.84`), version numbers (`v3.19.1`), URLs (`https://...`), prose slash
/// pairs (`read/write`, `and/or`), secrets (`.env`), and `::`-only symbol queries, avoiding all
/// SQLite work when no plausible indexed file basename or path suffix appears in the prompt.
pub(crate) fn query_may_contain_scip_path_token(raw_query: &str) -> bool {
    let scan_end = floor_char_boundary(raw_query, MAX_PROSE_SCAN_BYTES);
    let token_is_plausible_scip_path = |raw_tok: &str| -> bool {
        let trimmed = strip_line_col_suffix(trim_prose_path_wrappers(raw_tok));
        if trimmed.is_empty()
            || trimmed.len() > MAX_CANDIDATE_PATH_BYTES
            || trimmed.contains("::")
            || trimmed.contains("://")
            || (trimmed.contains('@') && trimmed.contains(':'))
            || trimmed.starts_with('~')
            || trimmed.starts_with('/')
            || trimmed.starts_with('\\')
            || trimmed.contains('*')
            || trimmed.contains('?')
            || contains_forbidden_prose_path_chars(trimmed)
        {
            return false;
        }
        if trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
        {
            return false;
        }
        let norm = trimmed.replace('\\', "/");
        let mut clean = norm.as_str();
        while let Some(rest) = clean.strip_prefix("./") {
            clean = rest;
        }
        clean = clean.trim_matches('/');
        if clean.is_empty()
            || clean == "."
            || clean.split('/').any(|s| s.is_empty() || s == "." || s == "..")
            || is_prose_secret_rel_path(clean)
        {
            return false;
        }
        let slash_count = clean.bytes().filter(|&b| b == b'/').count();
        let leaf = clean.rsplit('/').next().unwrap_or("");
        if leaf.is_empty() || !leaf.chars().any(char::is_alphanumeric) {
            return false;
        }
        has_path_like_shape(leaf) || slash_count >= 2
    };

    for raw_ws in raw_query[..scan_end].split_whitespace() {
        if let Some((before_md, after_md)) = raw_ws.split_once("](") {
            let link_target = after_md.split(')').next().unwrap_or(after_md);
            let label = before_md.trim_start_matches('[');
            if token_is_plausible_scip_path(link_target) || token_is_plausible_scip_path(label) {
                return true;
            }
        } else if token_is_plausible_scip_path(raw_ws) {
            return true;
        }
    }
    false
}

fn verified_canonical_workspace_root(effective_ws: &Path) -> Option<PathBuf> {
    let canon = fs::canonicalize(effective_ws).ok()?;
    verify_no_symlink_chain_full(&canon).ok()?;
    Some(canon)
}

/// Verify that `rel_path` resolves strictly inside an already-verified canonical `ws_canon` as an
/// existing regular file with zero symlinks along any relative component (`O_NOFOLLOW | O_NONBLOCK`,
/// zero bytes read), short-circuiting immediately on `NotFound`.
fn verify_workspace_regular_file_nofollow_prechecked(ws_canon: &Path, rel_path: &str) -> bool {
    if is_prose_secret_rel_path(rel_path) {
        return false;
    }
    let mut cursor = ws_canon.to_path_buf();
    let mut seg_count = 0usize;
    for comp in Path::new(rel_path).components() {
        let Component::Normal(seg) = comp else {
            return false;
        };
        seg_count += 1;
        if seg_count > MAX_PROSE_PATH_SEGMENTS {
            return false;
        }
        cursor.push(seg);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if !meta.file_type().is_symlink() => {}
            _ => return false,
        }
    }
    if seg_count == 0 || !cursor.starts_with(ws_canon) {
        return false;
    }
    open_read_nofollow(&cursor).is_ok()
}

/// Verify that `rel_path` resolves strictly inside canonical `ws_canon` as an existing regular
/// file with zero symlinks along any ancestor or relative component (`O_NOFOLLOW | O_NONBLOCK`,
/// zero bytes read).
#[cfg(test)]
pub(crate) fn verify_workspace_regular_file_nofollow(ws_canon: &Path, rel_path: &str) -> bool {
    if verify_no_symlink_chain_full(ws_canon).is_err() {
        return false;
    }
    verify_workspace_regular_file_nofollow_prechecked(ws_canon, rel_path)
}

/// Conservatively extract up to `max_paths` (capped at [`MAX_PROSE_ACTIVE_PATHS`]) verified
/// existing workspace-relative regular file paths mentioned in `prose`.
///
/// Pure lexical filtering + secret gating run before any `lstat`/`open(O_NOFOLLOW)`, and total
/// filesystem probes are bounded by [`MAX_PROSE_STAT_PROBES`] with zero directory traversal.
pub(crate) fn extract_verified_prose_paths_nofollow(
    prose: &str,
    effective_ws: &Path,
    max_paths: usize,
) -> Vec<String> {
    let cap = max_paths.min(MAX_PROSE_ACTIVE_PATHS);
    if cap == 0 || prose.trim().is_empty() {
        return Vec::new();
    }
    let scan_end = floor_char_boundary(prose, MAX_PROSE_SCAN_BYTES);
    let slice = &prose[..scan_end];

    let mut out = Vec::new();
    let mut probed_exact: HashSet<String> = HashSet::new();
    let mut accepted_lower: HashSet<String> = HashSet::new();
    let mut ws_canon_cache: Option<Option<PathBuf>> = None;
    let mut stat_probes = 0usize;

    for raw_ws in slice.split_whitespace() {
        if out.len() >= cap || stat_probes >= MAX_PROSE_STAT_PROBES {
            break;
        }
        // Extract both Markdown link target and link label (`[crates/foo/bar.rs](https://...)`).
        let mut sub_tokens: [Option<&str>; 2] = [Some(raw_ws), None];
        if let Some((before_md, after_md)) = raw_ws.split_once("](") {
            let link_target = after_md.split(')').next().unwrap_or(after_md);
            let label = before_md.trim_start_matches('[');
            sub_tokens = [
                (!link_target.is_empty()).then_some(link_target),
                (!label.is_empty()).then_some(label),
            ];
        }
        for tok in sub_tokens.into_iter().flatten() {
            if out.len() >= cap || stat_probes >= MAX_PROSE_STAT_PROBES {
                break;
            }
            let Some(rel) = lexically_normalize_prose_candidate(tok, effective_ws, &mut ws_canon_cache)
            else {
                continue;
            };
            let dedup_key = rel.to_ascii_lowercase();
            if accepted_lower.contains(&dedup_key) || !probed_exact.insert(rel.clone()) {
                continue;
            }
            let ws_canon_opt =
                ws_canon_cache.get_or_insert_with(|| verified_canonical_workspace_root(effective_ws));
            let Some(ws_canon) = ws_canon_opt.as_ref() else {
                return out;
            };
            stat_probes += 1;
            if verify_workspace_regular_file_nofollow_prechecked(ws_canon, &rel) {
                accepted_lower.insert(dedup_key);
                out.push(rel);
            }
        }
    }
    out
}

/// Resolve initial `(active_paths, PathGlobScopeMode)` for an incoming `recall_context` RPC:
/// - Explicit structured `active_paths` run untouched under [`PathGlobScopeMode::StrictFilter`].
/// - Empty `active_paths` extract verified repo-root prose paths under [`PathGlobScopeMode::BoostOnly`].
pub(crate) fn resolve_initial_recall_paths(
    explicit_active_paths: &[String],
    query: &str,
    ws_canon: &Path,
) -> (Vec<String>, PathGlobScopeMode) {
    if !explicit_active_paths.is_empty() {
        return (explicit_active_paths.to_vec(), PathGlobScopeMode::StrictFilter);
    }
    let paths = extract_verified_prose_paths_nofollow(query, ws_canon, MAX_PROSE_ACTIVE_PATHS);
    (paths, PathGlobScopeMode::BoostOnly)
}

/// Merge unambiguous SCIP file-leaf paths into `existing` after verifying `ws_canon` once and
/// validating every candidate via lexical secret gating + `O_NOFOLLOW` regular-file verification.
pub(crate) fn merge_verified_scip_prose_paths(
    ws_canon: &Path,
    existing: &mut Vec<String>,
    scip_paths: Vec<String>,
) {
    if scip_paths.is_empty() || existing.len() >= MAX_PROSE_ACTIVE_PATHS {
        return;
    }
    if verify_no_symlink_chain_full(ws_canon).is_err() {
        return;
    }
    let mut probed_exact: HashSet<String> = existing.iter().cloned().collect();
    let mut accepted_lower: HashSet<String> =
        existing.iter().map(|p| p.to_ascii_lowercase()).collect();
    for path in scip_paths {
        if existing.len() >= MAX_PROSE_ACTIVE_PATHS {
            break;
        }
        let key = path.to_ascii_lowercase();
        if accepted_lower.contains(&key) || !probed_exact.insert(path.clone()) {
            continue;
        }
        if verify_workspace_regular_file_nofollow_prechecked(ws_canon, &path) {
            accepted_lower.insert(key);
            existing.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_ws(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cortex-prose-paths-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join("_genesis")).expect("mkdir _genesis");
        fs::create_dir_all(dir.join("crates/cortex-cli/src")).expect("mkdir src");
        fs::create_dir_all(dir.join(".git/cortex")).expect("mkdir git");
        fs::write(dir.join("_genesis/constitution.yaml"), "version: 1\n").expect("write const");
        fs::write(dir.join("crates/cortex-cli/src/serve.rs"), "fn main() {}\n").expect("write rs");
        fs::write(dir.join("toolchains.lock.json"), "{}\n").expect("write lock");
        fs::write(dir.join(".env"), "SECRET=1\n").expect("write env");
        fs::write(dir.join(".env.example"), "SECRET=example\n").expect("write env example");
        fs::write(dir.join("server.pem"), "KEY\n").expect("write pem");
        fs::write(dir.join(".git/cortex/ws_cap.token"), "tok\n").expect("write token");
        dir
    }

    #[test]
    fn extracts_verified_relative_markdown_line_col_and_rejects_nonexistent_and_prose() {
        let ws = make_temp_ws("basic");
        let prose = "Inspect `_genesis/constitution.yaml`, [serve](crates/cortex-cli/src/serve.rs#L12-L20), \
            (toolchains.lock.json:1:5), v3.19.1, e.g. 0.84, crate::serve::run, \
            https://example.com/crates/cortex-cli/src/serve.rs, and missing/file.rs.";
        let paths = extract_verified_prose_paths_nofollow(prose, &ws, 16);
        assert_eq!(
            paths,
            vec![
                "_genesis/constitution.yaml",
                "crates/cortex-cli/src/serve.rs",
                "toolchains.lock.json",
            ]
        );
        // Pure prose with zero path-like tokens returns empty.
        assert!(extract_verified_prose_paths_nofollow("explain how caching works", &ws, 16).is_empty());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn rejects_secrets_traversal_outside_paths_directories_and_symlinks() {
        let ws = make_temp_ws("sec");
        let outside = std::env::temp_dir().join(format!("cortex-prose-outside-{}.txt", std::process::id()));
        fs::write(&outside, "outside").expect("write outside");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ws.join("escape_link.rs")).expect("leaf symlink");
            std::os::unix::fs::symlink(ws.join("crates"), ws.join("linked_dir")).expect("dir symlink");
        }

        let prose = format!(
            "Check .env .env.example server.pem .git/cortex/ws_cap.token \
             ../escape.rs %2e%2e/escape.rs {} crates escape_link.rs linked_dir/cortex-cli/src/serve.rs \
             ~/.cortex/cortex.sqlite git@github.com:org/repo.git",
            outside.display()
        );
        let paths = extract_verified_prose_paths_nofollow(&prose, &ws, 16);
        assert!(
            paths.is_empty(),
            "secrets, traversal, outside paths, directories, and symlinks must all be rejected: {paths:?}"
        );
        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn caps_extracted_paths_at_sixteen_and_handles_backslashes() {
        let ws = make_temp_ws("cap");
        let mut tokens = Vec::new();
        for i in 0..20usize {
            let rel = format!("crates/cortex-cli/src/f{i}.rs");
            fs::write(ws.join(&rel), "fn f() {}\n").expect("write file");
            tokens.push(if i == 0 {
                rel.replace('/', "\\")
            } else {
                rel
            });
        }
        let prose = tokens.join(" ");
        let paths = extract_verified_prose_paths_nofollow(&prose, &ws, 32);
        assert_eq!(paths.len(), MAX_PROSE_ACTIVE_PATHS);
        assert_eq!(paths[0], "crates/cortex-cli/src/f0.rs");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn hardens_secrets_depth_markdown_labels_trailing_dotdot_and_scip_precheck() {
        let ws = make_temp_ws("hardening");
        fs::create_dir_all(ws.join(".azure")).expect("mkdir .azure");
        fs::write(ws.join(".azure/config"), "secret\n").expect("write azure");
        fs::write(ws.join("credentials.ini"), "secret\n").expect("write creds");
        fs::write(ws.join("id_rsa_work"), "secret\n").expect("write ssh");
        let ws_canon = fs::canonicalize(&ws).expect("canon");

        // Secret alignment, leading slash, Windows drive, and >24 segment depth rejected lexically.
        let deep = format!("{}/leaf.rs", vec!["a"; 25].join("/"));
        for forbidden in [
            ".azure/config",
            "credentials.ini",
            "credentials.txt",
            "id_rsa_work",
            "id_ed25519_ci",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
            deep.as_str(),
        ] {
            assert!(
                is_prose_secret_rel_path(forbidden),
                "expected `{forbidden}` rejected by lexical secret/depth gate"
            );
            assert!(!verify_workspace_regular_file_nofollow(&ws_canon, forbidden));
        }

        // Trailing `/..` and wrapped `(.../..).` must NOT be mutated into valid files.
        let dotdot = extract_verified_prose_paths_nofollow(
            "Check crates/cortex-cli/src/serve.rs/.. and (crates/cortex-cli/src/serve.rs/..).",
            &ws,
            16,
        );
        assert!(dotdot.is_empty(), "trailing `/..` must be rejected: {dotdot:?}");

        // Markdown link with URL target preserves path in link label.
        let md_label = extract_verified_prose_paths_nofollow(
            "Inspect [`crates/cortex-cli/src/serve.rs`](https://github.com/org/repo/blob/main/crates/cortex-cli/src/serve.rs).",
            &ws,
            16,
        );
        assert_eq!(md_label, vec!["crates/cortex-cli/src/serve.rs"]);

        // Pure prose / chatter / decimals / versions / URLs / prose slashes / secrets / `::` skip SCIP precheck cleanly.
        assert!(!query_may_contain_scip_path_token("thanks a lot."));
        assert!(!query_may_contain_scip_path_token("explain how caching works"));
        assert!(!query_may_contain_scip_path_token("inspect SqlitePool::acquire"));
        assert!(!query_may_contain_scip_path_token("threshold 0.84 vs v3.19.1"));
        assert!(!query_may_contain_scip_path_token("see https://example.com/a/b.rs for details"));
        assert!(!query_may_contain_scip_path_token("toggle read/write and/or flags"));
        assert!(!query_may_contain_scip_path_token("never read .env or .env.local"));
        assert!(query_may_contain_scip_path_token("check rpc_admin/mod.rs."));
        assert!(query_may_contain_scip_path_token("check `serve.rs`."));

        // Missing wrong-case candidate before real file does NOT shadow real file in merge helper.
        let mut merged = Vec::new();
        merge_verified_scip_prose_paths(
            &ws_canon,
            &mut merged,
            vec![
                "crates/cortex-cli/src/nonexistent_first.rs".to_string(),
                "crates/cortex-cli/src/serve.rs".to_string(),
            ],
        );
        assert_eq!(merged, vec!["crates/cortex-cli/src/serve.rs"]);

        let _ = fs::remove_dir_all(&ws);
    }
}
