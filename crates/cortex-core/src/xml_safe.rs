//! Canonical XML escaping and CSPRNG boundary-nonce helpers (`DC-5`, §5.2 & §5.4).

#![forbid(unsafe_code)]

use crate::ipc_auth::fill_os_csprng_bytes;
use std::io;

/// Escape all 5 XML special characters (`&`, `<`, `>`, `"`, `'`) per §5.2 & §5.4.
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Generate a `128-bit` (`32` lowercase hex chars) CSPRNG boundary nonce from OS `/dev/urandom`.
pub fn generate_csprng_nonce_hex() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    fill_os_csprng_bytes(&mut bytes)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for &b in &bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_and_nonce_work() {
        assert_eq!(
            xml_escape(r#"<tag a="1" b='2'>&</tag>"#),
            "&lt;tag a=&quot;1&quot; b=&apos;2&apos;&gt;&amp;&lt;/tag&gt;"
        );
        let n1 = generate_csprng_nonce_hex().expect("nonce 1");
        let n2 = generate_csprng_nonce_hex().expect("nonce 2");
        assert_eq!(n1.len(), 32);
        assert!(n1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(n1, n2);
    }
}
