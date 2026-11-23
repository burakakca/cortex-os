//! High-Entropy Credential Pattern Redactor (Vendor Tokens, Bearer JWTs, URL Credentials, PEM)
//! for `cortex orchestrate` Output & Structured Logs (`#17`).

#![forbid(unsafe_code)]

use super::secret_proxy::REDACTED_SECRET_PLACEHOLDER;

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn is_token_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn scan_token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && is_token_byte(bytes[end]) {
        end += 1;
    }
    while end > start && matches!(bytes[end - 1], b'.' | b'-' | b'+') {
        end -= 1;
    }
    end
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        if let Some(hdr_end_rel) = rest[start..].find("PRIVATE KEY-----") {
            out.push_str(&rest[..start]);
            out.push_str(REDACTED_SECRET_PLACEHOLDER);
            let after_hdr = start + hdr_end_rel + "PRIVATE KEY-----".len();
            if let Some(end_rel) = rest[after_hdr..].find("-----END ") {
                let end_start = after_hdr + end_rel;
                if let Some(tail_rel) = rest[end_start..].find("-----") {
                    let after_first = end_start + tail_rel + 5;
                    if let Some(final_rel) = rest[after_first..].find("-----") {
                        rest = &rest[after_first + final_rel + 5..];
                        continue;
                    }
                }
            }
            rest = &rest[after_hdr..];
        } else {
            out.push_str(&rest[..start + 11]);
            rest = &rest[start + 11..];
        }
    }
    out.push_str(rest);
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if let Some(rel) = input[i..].find("://") {
            let scheme_end = i + rel + 3;
            out.push_str(&input[i..scheme_end]);
            let rest = &input[scheme_end..];
            let auth_limit = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\'' | '"' | '>' | ')')
                })
                .unwrap_or(rest.len());
            let authority = &rest[..auth_limit];
            if let Some(at_pos) = authority.rfind('@')
                && authority[..at_pos].contains(':')
                && !authority[..at_pos].is_empty()
            {
                out.push_str(REDACTED_SECRET_PLACEHOLDER);
                out.push('@');
                i = scheme_end + at_pos + 1;
                continue;
            }
            i = scheme_end;
        } else {
            out.push_str(&input[i..]);
            break;
        }
    }
    out
}

pub(crate) fn redact_high_entropy_token_patterns(text: &str) -> String {
    const PREFIXED_TOKENS: &[(&str, usize)] = &[
        ("github_pat_", 24),
        ("sk-ant-", 16),
        ("sk-proj-", 16),
        ("sk-live-", 16),
        ("sk-test-", 16),
        ("sk-", 20),
        ("ghp_", 16),
        ("gho_", 16),
        ("ghu_", 16),
        ("ghs_", 16),
        ("ghr_", 16),
        ("AIza", 20),
        ("xoxb-", 16),
        ("xoxp-", 16),
        ("xoxa-", 16),
        ("xoxs-", 16),
        ("glpat-", 16),
        ("npm_", 16),
        ("pypi-", 16),
        ("hf_", 20),
        ("sq0atp-", 16),
        ("sq0csp-", 16),
    ];

    let stage1 = redact_url_credentials(&redact_pem_blocks(text));
    let bytes = stage1.as_bytes();
    let mut out = String::with_capacity(stage1.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if is_token_boundary(bytes, i)
            && stage1.len().saturating_sub(i) > 7
            && stage1[i..].get(..7).is_some_and(|s| s.eq_ignore_ascii_case("bearer "))
        {
            let tok_start = i + 7;
            let tok_end = scan_token_end(bytes, tok_start);
            if tok_end.saturating_sub(tok_start) >= 20 {
                out.push_str(&stage1[i..tok_start]);
                out.push_str(REDACTED_SECRET_PLACEHOLDER);
                i = tok_end;
                continue;
            }
        }

        if is_token_boundary(bytes, i)
            && (stage1[i..].starts_with("AKIA") || stage1[i..].starts_with("ASIA"))
            && i + 20 <= bytes.len()
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && (i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric())
        {
            out.push_str(REDACTED_SECRET_PLACEHOLDER);
            i += 20;
            continue;
        }

        let mut matched_end = None;
        if is_token_boundary(bytes, i) {
            for (prefix, min_len) in PREFIXED_TOKENS {
                if stage1[i..].starts_with(prefix) {
                    let end = scan_token_end(bytes, i);
                    if end.saturating_sub(i) >= *min_len {
                        matched_end = Some(end);
                        break;
                    }
                }
            }
        }
        if let Some(end) = matched_end {
            out.push_str(REDACTED_SECRET_PLACEHOLDER);
            i = end;
            continue;
        }

        let ch = stage1[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
