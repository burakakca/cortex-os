//! Secret-targeted glob and hidden-search extension classification split from `deobfuscate.rs`.

#![forbid(unsafe_code)]

use super::deobfuscate::{
    SECRET_DIRS, deobfuscate_variants, expand_comma_braces, posix_glob_match_segment,
};

const SAFE_HIDDEN_SEARCH_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "pyi", "go", "java", "kt", "kts",
    "swift", "c", "cc", "cpp", "cxx", "h", "hh", "hpp", "cs", "rb", "php", "scala", "zig",
    "lua", "ex", "exs", "erl", "hs", "ml", "mli", "clj", "dart", "r", "md", "markdown", "mdx",
    "rst", "txt", "html", "htm", "css", "scss", "sass", "less", "svg", "sql", "proto",
    "graphql", "gql", "sh", "bash", "zsh", "fish", "vim", "vue", "svelte", "astro",
];

/// Return `true` iff `pattern` is strictly a safe explicit non-secret source/doc extension filter
/// (e.g., `*.rs`, `**/*.ts`, `*.md`) that cannot match any Tier-2B secret filename (`ADR-0014` §2).
/// Explicitly rejects `*.yml`, `*.yaml`, `*.json`, `*.toml`, `*.pem`, `*.key`, `*.p12`, `*.pfx`,
/// `*.env*`, brace expressions, char classes, and wildcards without an explicit safe extension.
pub(crate) fn is_safe_hidden_search_extension_glob(pattern: &str) -> bool {
    let norm = pattern.trim().replace('\\', "/");
    if norm.is_empty()
        || norm.contains(['{', '}', '[', ']', '?', '\0', '\n', '\r'])
        || norm.contains("..")
    {
        return false;
    }
    let last = norm.rsplit('/').next().unwrap_or(&norm);
    let Some(ext) = last.strip_prefix("*.") else {
        return false;
    };
    if ext.is_empty() || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let ext_low = ext.to_ascii_lowercase();
    SAFE_HIDDEN_SEARCH_EXTENSIONS.contains(&ext_low.as_str())
}

fn segment_explicitly_targets_secret(seg: &str) -> bool {
    let low = seg.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if cortex_core::grants::tiers::is_tier2b_secret_filename(&low)
        || matches!(
            low.as_str(),
            "ws_cap.token"
                | "snapshot.key"
                | "grants.key"
                | "dek_keyring.json"
                | "webauthn_creds.json"
        )
    {
        return true;
    }
    let normalized_dot = if let Some(rest) = low.strip_prefix("[.]") {
        format!(".{rest}")
    } else {
        low.clone()
    };
    if normalized_dot.starts_with('.') {
        const DOT_SECRET_PROBES: &[&str] = &[
            ".env",
            ".env.local",
            ".env.production",
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
            ".credentials",
            ".credentials.json",
        ];
        if DOT_SECRET_PROBES
            .iter()
            .any(|probe| posix_glob_match_segment(&normalized_dot, probe))
        {
            return true;
        }
    }
    if matches!(low.as_str(), "*" | "**" | "*.*" | "?") || low.ends_with(".pub") {
        return false;
    }
    const KEY_PROBES: &[&str] = &["server.pem", "priv.key", "cert.p12", "cert.pfx"];
    if KEY_PROBES
        .iter()
        .any(|probe| posix_glob_match_segment(&low, probe))
        && !posix_glob_match_segment(&low, "main.rs")
        && !posix_glob_match_segment(&low, "readme.txt")
        && !posix_glob_match_segment(&low, "package.json")
    {
        return true;
    }
    const SSH_PROBES: &[&str] = &["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"];
    if SSH_PROBES
        .iter()
        .any(|probe| posix_glob_match_segment(&low, probe))
        && !posix_glob_match_segment(&low, "readme")
        && !posix_glob_match_segment(&low, "main")
    {
        return true;
    }
    const CRED_PROBES: &[&str] = &[
        "credentials",
        "credentials.json",
        "credentials.toml",
        "credentials.yaml",
        "credentials.yml",
        "ws_cap.token",
        "dek_keyring.json",
        "webauthn_creds.json",
    ];
    CRED_PROBES
        .iter()
        .any(|probe| posix_glob_match_segment(&low, probe))
        && !posix_glob_match_segment(&low, "package.json")
        && !posix_glob_match_segment(&low, "cargo.toml")
        && !posix_glob_match_segment(&low, "config.yaml")
        && !posix_glob_match_segment(&low, "ci.yml")
        && !posix_glob_match_segment(&low, "readme")
}

/// Return `true` iff a search glob/pattern (or brace/deobfuscated branch) explicitly targets any
/// Tier-2B secret filename or hidden secret directory (`ADR-0014` §2 & §4 `find -name` defense).
pub(crate) fn is_secret_targeted_glob_pattern(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut candidates = vec![trimmed.to_string()];
    let (expanded, overflow) = expand_comma_braces(trimmed);
    if overflow {
        return true;
    }
    for v in expanded {
        if !candidates.contains(&v) {
            candidates.push(v);
        }
    }
    let deob = deobfuscate_variants(trimmed);
    if deob.overflow {
        return true;
    }
    for v in deob.variants {
        if !candidates.contains(&v) {
            candidates.push(v);
        }
    }

    for cand in &candidates {
        let norm = cand.replace('\\', "/");
        let segs: Vec<&str> = norm
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if segs.is_empty() {
            continue;
        }
        if segs.iter().any(|s| {
            SECRET_DIRS.iter().any(|d| {
                s.eq_ignore_ascii_case(d)
                    || (s.starts_with('.') && posix_glob_match_segment(s, d))
            })
        }) || segs.windows(2).any(|w| {
            w[0].eq_ignore_ascii_case(".git") && w[1].eq_ignore_ascii_case("cortex")
        }) {
            return true;
        }
        if let Some(last) = segs.last()
            && segment_explicitly_targets_secret(last)
        {
            return true;
        }
    }
    false
}
