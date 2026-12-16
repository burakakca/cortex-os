//! Bounded `O(1)`-memory RFC 8259 byte-streaming JSON reader for Cursor `beforeReadFile`.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufReader, Read};

pub(super) const MAX_JSON_NEST_DEPTH: usize = 64;

struct BoundedReader<R> {
    inner: R,
    bytes_read: usize,
    limit: usize,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, limit: usize) -> Self {
        Self {
            inner,
            bytes_read: 0,
            limit,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.bytes_read > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "beforeReadFile stdin exceeded 32 MiB cap",
            ));
        }
        let max_allowed = self.limit.saturating_sub(self.bytes_read).saturating_add(1);
        let to_read = buf.len().min(max_allowed);
        let n = self.inner.read(&mut buf[..to_read])?;
        self.bytes_read = self.bytes_read.saturating_add(n);
        if self.bytes_read > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "beforeReadFile stdin exceeded 32 MiB cap",
            ));
        }
        Ok(n)
    }
}

pub(super) struct JsonStream<R: Read> {
    reader: BufReader<BoundedReader<R>>,
}

impl<R: Read> JsonStream<R> {
    pub(super) fn new(reader: R, limit: usize) -> Self {
        Self {
            reader: BufReader::with_capacity(8192, BoundedReader::new(reader, limit)),
        }
    }

    pub(super) fn peek(&mut self) -> Result<Option<u8>, String> {
        let buf = self
            .reader
            .fill_buf()
            .map_err(|e| format!("beforeReadFile stdin read error: {e}"))?;
        Ok(buf.first().copied())
    }

    pub(super) fn consume_one(&mut self) {
        self.reader.consume(1);
    }

    fn next_byte(&mut self) -> Result<Option<u8>, String> {
        let b = self.peek()?;
        if b.is_some() {
            self.reader.consume(1);
        }
        Ok(b)
    }

    pub(super) fn req_byte(&mut self) -> Result<u8, String> {
        self.next_byte()?
            .ok_or_else(|| "unexpected EOF in beforeReadFile JSON".to_string())
    }

    pub(super) fn skip_ws(&mut self) -> Result<(), String> {
        while let Some(b) = self.peek()? {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.reader.consume(1);
            } else {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws()?;
        let got = self.req_byte()?;
        if got != expected {
            return Err(format!(
                "expected '{}' in beforeReadFile JSON",
                expected as char
            ));
        }
        Ok(())
    }

    pub(super) fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        for &b in lit {
            if self.req_byte()? != b {
                return Err("invalid JSON literal in beforeReadFile stdin".to_string());
            }
        }
        Ok(())
    }

    fn read_hex4(&mut self) -> Result<u16, String> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.req_byte()?;
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid \\uXXXX escape in beforeReadFile JSON".to_string()),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn read_escape_char(&mut self) -> Result<char, String> {
        match self.req_byte()? {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\x08'),
            b'f' => Ok('\x0c'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                let code = self.read_hex4()?;
                if (0xD800..=0xDBFF).contains(&code) {
                    if self.req_byte()? != b'\\' || self.req_byte()? != b'u' {
                        return Err("unpaired high surrogate in beforeReadFile JSON".to_string());
                    }
                    let low = self.read_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err("invalid low surrogate in beforeReadFile JSON".to_string());
                    }
                    let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                    char::from_u32(cp)
                        .ok_or_else(|| "invalid Unicode scalar in beforeReadFile JSON".to_string())
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    Err("unpaired low surrogate in beforeReadFile JSON".to_string())
                } else {
                    char::from_u32(code as u32)
                        .ok_or_else(|| "invalid Unicode escape in beforeReadFile JSON".to_string())
                }
            }
            _ => Err("invalid JSON string escape in beforeReadFile stdin".to_string()),
        }
    }

    fn read_utf8_char_from_first(&mut self, first: u8) -> Result<char, String> {
        let len = if first < 0x80 {
            return Ok(first as char);
        } else if first & 0xE0 == 0xC0 {
            2
        } else if first & 0xF0 == 0xE0 {
            3
        } else if first & 0xF8 == 0xF0 {
            4
        } else {
            return Err("invalid UTF-8 lead byte in beforeReadFile JSON".to_string());
        };
        let mut buf = [first, 0, 0, 0];
        for slot in buf.iter_mut().take(len).skip(1) {
            *slot = self.req_byte()?;
        }
        let s = std::str::from_utf8(&buf[..len])
            .map_err(|_| "invalid UTF-8 sequence in beforeReadFile JSON".to_string())?;
        s.chars()
            .next()
            .ok_or_else(|| "empty UTF-8 char in beforeReadFile JSON".to_string())
    }

    /// Parse a JSON string enforcing `max_bytes` *during* streaming (never allocates > `max_bytes`).
    pub(super) fn read_bounded_string(&mut self, max_bytes: usize) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        loop {
            let b = self.req_byte()?;
            match b {
                b'"' => return Ok(out),
                0x00..=0x1F => {
                    return Err(
                        "unescaped control character in beforeReadFile JSON string".to_string(),
                    );
                }
                b'\\' => {
                    let ch = self.read_escape_char()?;
                    if out.len().saturating_add(ch.len_utf8()) > max_bytes {
                        return Err(
                            "beforeReadFile metadata string exceeded 16 KiB limit".to_string(),
                        );
                    }
                    out.push(ch);
                }
                other => {
                    let ch = self.read_utf8_char_from_first(other)?;
                    if out.len().saturating_add(ch.len_utf8()) > max_bytes {
                        return Err(
                            "beforeReadFile metadata string exceeded 16 KiB limit".to_string(),
                        );
                    }
                    out.push(ch);
                }
            }
        }
    }

    pub(super) fn read_opt_bounded_string(
        &mut self,
        max_bytes: usize,
    ) -> Result<Option<String>, String> {
        self.skip_ws()?;
        match self.peek()? {
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(None)
            }
            Some(b'"') => self.read_bounded_string(max_bytes).map(Some),
            _ => Err("expected string or null in beforeReadFile JSON".to_string()),
        }
    }

    /// Skip an arbitrary JSON string in true `O(1)` memory (0 heap allocations).
    fn skip_string(&mut self) -> Result<(), String> {
        self.expect_byte(b'"')?;
        loop {
            let b = self.req_byte()?;
            match b {
                b'"' => return Ok(()),
                0x00..=0x1F => {
                    return Err("unescaped control character in skipped JSON string".to_string());
                }
                b'\\' => {
                    let _ = self.read_escape_char()?;
                }
                other if other >= 0x80 => {
                    let _ = self.read_utf8_char_from_first(other)?;
                }
                _ => {}
            }
        }
    }

    fn skip_number(&mut self) -> Result<(), String> {
        if self.peek()? == Some(b'-') {
            self.reader.consume(1);
        }
        match self.req_byte()? {
            b'0' => {}
            b'1'..=b'9' => {
                while self.peek()?.is_some_and(|b| b.is_ascii_digit()) {
                    self.reader.consume(1);
                }
            }
            _ => return Err("invalid JSON number in beforeReadFile stdin".to_string()),
        }
        if self.peek()? == Some(b'.') {
            self.reader.consume(1);
            if !self.req_byte()?.is_ascii_digit() {
                return Err("invalid JSON fraction in beforeReadFile stdin".to_string());
            }
            while self.peek()?.is_some_and(|b| b.is_ascii_digit()) {
                self.reader.consume(1);
            }
        }
        if self.peek()?.is_some_and(|b| matches!(b, b'e' | b'E')) {
            self.reader.consume(1);
            if self.peek()?.is_some_and(|b| matches!(b, b'+' | b'-')) {
                self.reader.consume(1);
            }
            if !self.req_byte()?.is_ascii_digit() {
                return Err("invalid JSON exponent in beforeReadFile stdin".to_string());
            }
            while self.peek()?.is_some_and(|b| b.is_ascii_digit()) {
                self.reader.consume(1);
            }
        }
        Ok(())
    }

    pub(super) fn skip_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_NEST_DEPTH {
            return Err("beforeReadFile JSON exceeded max nesting depth".to_string());
        }
        self.skip_ws()?;
        match self.peek()? {
            Some(b'"') => self.skip_string(),
            Some(b'{') => {
                self.reader.consume(1);
                self.skip_ws()?;
                if self.peek()? == Some(b'}') {
                    self.reader.consume(1);
                    return Ok(());
                }
                loop {
                    self.skip_ws()?;
                    self.skip_string()?;
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws()?;
                    match self.req_byte()? {
                        b',' => continue,
                        b'}' => return Ok(()),
                        _ => return Err("expected ',' or '}' in beforeReadFile JSON".to_string()),
                    }
                }
            }
            Some(b'[') => {
                self.reader.consume(1);
                self.skip_ws()?;
                if self.peek()? == Some(b']') {
                    self.reader.consume(1);
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws()?;
                    match self.req_byte()? {
                        b',' => continue,
                        b']' => return Ok(()),
                        _ => return Err("expected ',' or ']' in beforeReadFile JSON".to_string()),
                    }
                }
            }
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            _ => Err("invalid JSON value in beforeReadFile stdin".to_string()),
        }
    }

    pub(super) fn expect_eof(&mut self) -> Result<(), String> {
        self.skip_ws()?;
        if self.peek()?.is_some() {
            return Err("unexpected trailing data after beforeReadFile JSON object".to_string());
        }
        Ok(())
    }
}
