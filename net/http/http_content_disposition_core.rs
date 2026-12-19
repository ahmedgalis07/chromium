// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust parser for the `Content-Disposition` header, behind
//! `net/http/http_content_disposition.h`.
//!
//! This module has no FFI dependencies so that it can be unit tested on its
//! own. Charset conversion and base64 decoding are supplied by the caller
//! through [`Host`], because in Chromium they come from ICU and `base`; the
//! `cxx` bridge in `http_content_disposition_rust.rs` wires them up.
//!
//! The behaviour matches the previous C++ implementation byte for byte,
//! including its quirks (see the comments on [`decode_word`]). The
//! differences are in cost only:
//! - Header parameters are scanned in a single pass over borrowed slices.
//!   Nothing is copied until a value is actually decoded.
//! - Decoded words are appended straight into one output buffer instead of
//!   going through a temporary string per word, per encoding step.
//! - Percent-decoding reuses `escape_core` and skips the work entirely when
//!   a word has no `%`.

use escape_core::{rule, unescape_binary_into};

/// `HttpContentDisposition::ParseResultFlags`. Must match the C++ enum.
pub mod flags {
    pub const HAS_DISPOSITION_TYPE: i32 = 1 << 0;
    pub const HAS_UNKNOWN_DISPOSITION_TYPE: i32 = 1 << 1;
    pub const HAS_FILENAME: i32 = 1 << 2;
    pub const HAS_EXT_FILENAME: i32 = 1 << 3;
    pub const HAS_NON_ASCII_STRINGS: i32 = 1 << 4;
    pub const HAS_PERCENT_ENCODED_STRINGS: i32 = 1 << 5;
    pub const HAS_RFC2047_ENCODED_STRINGS: i32 = 1 << 6;
    pub const HAS_SINGLE_QUOTED_FILENAME: i32 = 1 << 7;
}

/// Services the parser needs from its embedder. Each method appends its
/// result to `out`.
pub trait Host {
    /// `base::Base64Decode()` with the default (strict) policy.
    fn base64_decode(&self, input: &[u8], out: &mut Vec<u8>) -> bool;
    /// `net::ConvertToUtf8()`.
    fn convert_to_utf8(&self, text: &[u8], charset: &[u8], out: &mut Vec<u8>) -> bool;
    /// `net::ConvertToUtf8AndNormalize()`. `out` receives whatever the
    /// conversion produced, even on failure.
    fn convert_to_utf8_and_normalize(&self, text: &[u8], charset: &[u8], out: &mut Vec<u8>)
        -> bool;
    /// Converts a non-ASCII, non-UTF-8 `word`: through `referrer_charset`
    /// when that is non-empty and works, otherwise through the native OS
    /// multibyte charset.
    fn legacy_to_utf8(&self, word: &[u8], referrer_charset: &[u8], out: &mut Vec<u8>);
}

/// The parsed header.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ContentDisposition {
    pub is_attachment: bool,
    pub filename: Vec<u8>,
    /// A combination of [`flags`].
    pub parse_result_flags: i32,
}

// --- HTTP token helpers (net/http/http_util.cc) ---------------------------

fn is_lws(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn trim_lws(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if !is_lws(*first) {
            break;
        }
        s = rest;
    }
    while let [rest @ .., last] = s {
        if !is_lws(*last) {
            break;
        }
        s = rest;
    }
    s
}

/// RFC 7230 section 3.2.6 `tchar`, as a 256-bit set.
const TOKEN_CHARS: [u32; 8] = {
    let mut set = [0u32; 8];
    let mut i = 0usize;
    while i < 256 {
        let c = i as u8;
        let excluded = c >= 0x7F
            || c <= 0x20
            || matches!(
                c,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'{'
                    | b'}'
            );
        if !excluded {
            set[i >> 5] |= 1 << (i & 31);
        }
        i += 1;
    }
    set
};

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&c| TOKEN_CHARS[(c >> 5) as usize] & (1 << (c & 31)) != 0)
}

/// Returns the end of the value starting at `start`: the first `delim` that
/// is not inside a double-quoted string, or `s.len()`. Inside quotes, a
/// backslash escapes the next byte. This is `base::StringTokenizer` with
/// `"` as the quote character.
fn value_end(s: &[u8], start: usize, delim: u8) -> usize {
    let mut in_quote = false;
    let mut in_escape = false;
    for (i, &c) in s.iter().enumerate().skip(start) {
        if in_quote {
            if in_escape {
                in_escape = false;
            } else if c == b'\\' {
                in_escape = true;
            } else if c == b'"' {
                in_quote = false;
            }
        } else if c == delim {
            return i;
        } else if c == b'"' {
            in_quote = true;
        }
    }
    s.len()
}

/// The first comma-separated value of a header, trimmed. This is what
/// `HttpUtil::ValuesIterator(header, ',', false)` yields first.
pub fn first_value(header: &[u8]) -> &[u8] {
    trim_lws(&header[..value_end(header, 0, b',')])
}

/// One `name=value` parameter.
struct Param<'a> {
    name: &'a [u8],
    /// The value with LWS trimmed and, if it was quoted, still quoted.
    raw_value: &'a [u8],
    /// Whether `raw_value` is a well-formed quoted string.
    quoted: bool,
}

impl Param<'_> {
    /// The value with quoted-pairs resolved, as
    /// `NameValuePairsIterator::value()` returns it.
    fn value(&self) -> std::borrow::Cow<'_, [u8]> {
        if !self.quoted {
            return self.raw_value.into();
        }
        let inner = &self.raw_value[1..self.raw_value.len() - 1];
        if !inner.contains(&b'\\') {
            return inner.into();
        }
        let mut out = Vec::with_capacity(inner.len());
        let mut prev_escape = false;
        for &c in inner {
            if c == b'\\' && !prev_escape {
                prev_escape = true;
                continue;
            }
            prev_escape = false;
            out.push(c);
        }
        out.into()
    }
}

/// `HttpUtil::NameValuePairsIterator` with `;` as the delimiter, values
/// required and non-strict quotes. Stops at the first malformed parameter.
struct Params<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Params<'a> {
    type Item = Param<'a>;

    fn next(&mut self) -> Option<Param<'a>> {
        // Skip parameters that are empty after trimming.
        let pair = loop {
            if self.pos >= self.s.len() {
                return None;
            }
            let end = value_end(self.s, self.pos, b';');
            let pair = trim_lws(&self.s[self.pos..end]);
            self.pos = end + 1;
            if !pair.is_empty() {
                break pair;
            }
        };
        // Malformed parameters end the iteration.
        let fail = |this: &mut Self| {
            this.pos = this.s.len();
            None
        };
        let equals = match pair.iter().position(|&c| c == b'=') {
            Some(0) | None => return fail(self),
            Some(i) => i,
        };
        let name = trim_lws(&pair[..equals]);
        if name.contains(&b'"') {
            return fail(self);
        }
        let mut raw_value = trim_lws(&pair[equals + 1..]);
        if raw_value.is_empty() {
            return fail(self);
        }
        let mut quoted = false;
        if raw_value[0] == b'"' {
            if raw_value.len() == 1 || raw_value[raw_value.len() - 1] != b'"' {
                // Gracefully recover from a missing closing quote.
                raw_value = &raw_value[1..];
            } else {
                quoted = true;
            }
        }
        Some(Param { name, raw_value, quoted })
    }
}

// --- Encoded-word decoding ------------------------------------------------

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `base::IsStringUTF8()`: valid UTF-8 with no noncharacters.
fn is_utf8(s: &[u8]) -> bool {
    match std::str::from_utf8(s) {
        Ok(s) => s.chars().all(|c| {
            let c = c as u32;
            !(0xFDD0..=0xFDEF).contains(&c) && (c & 0xFFFE) != 0xFFFE
        }),
        Err(_) => false,
    }
}

/// Decodes RFC 2047 section 4.2 "Q" encoding into `out`.
fn decode_q(input: &[u8], out: &mut Vec<u8>) -> bool {
    out.reserve(input.len());
    let mut i = 0;
    while i < input.len() {
        let c = input[i];
        match c {
            b'_' => out.push(b' '),
            b'=' => {
                let (Some(hi), Some(lo)) = (
                    input.get(i + 1).copied().and_then(hex_value),
                    input.get(i + 2).copied().and_then(hex_value),
                ) else {
                    return false;
                };
                out.push(hi * 16 + lo);
                i += 2;
            }
            // Only printable ASCII represents itself.
            0x21..=0x7E if c != b'?' => out.push(c),
            _ => return false,
        }
        i += 1;
    }
    true
}

/// Percent-decodes `word` (all `%XX` sequences, as
/// `base::UnescapeBinaryURLComponent(word, NORMAL)` does), appending it to
/// `out`. Returns whether anything was decoded.
fn percent_decode_into(word: &[u8], out: &mut Vec<u8>) -> bool {
    let start = out.len();
    if !word.contains(&b'%') {
        out.extend_from_slice(word);
        return false;
    }
    out.resize(start + word.len(), 0);
    let n = unescape_binary_into(word, rule::NORMAL, &mut out[start..]);
    out.truncate(start + n);
    // Decoding shortens the text exactly when a sequence was decoded.
    n != word.len()
}

/// Decodes one whitespace-separated word of a `filename` value, appending it
/// to `out`. Returns `None` if the whole value must be rejected, otherwise
/// whether the word was an RFC 2047 encoded-word.
///
/// This mirrors the old C++ `DecodeWord()` exactly, quirks included: the
/// word is split on `?` with empty pieces dropped, so `=??q?...` is not
/// rejected for its empty charset, and a word made only of `=` and `?`
/// characters that ends in `=` decodes to nothing.
fn decode_word(
    word: &[u8],
    referrer_charset: &[u8],
    host: &dyn Host,
    out: &mut Vec<u8>,
    flags: &mut i32,
) -> Option<bool> {
    if !word.is_ascii() {
        // Try UTF-8, then the referrer charset, then the OS default charset.
        if is_utf8(word) {
            out.extend_from_slice(word);
        } else {
            host.legacy_to_utf8(word, referrer_charset, out);
        }
        *flags |= self::flags::HAS_NON_ASCII_STRINGS;
        return Some(false);
    }

    // RFC 2047: =?charset?<E>?<encoded string>?= where <E> is B or Q.
    let mut is_rfc2047 = true;
    let mut charset: &[u8] = b"";
    let mut is_base64 = false;
    let start = out.len();
    for (index, part) in word.split(|&c| c == b'?').filter(|p| !p.is_empty()).enumerate() {
        match index {
            0 => {
                if part != b"=" {
                    is_rfc2047 = false;
                    break;
                }
            }
            1 => charset = part,
            2 => {
                if part.len() != 1 || !matches!(part[0], b'b' | b'B' | b'q' | b'Q') {
                    is_rfc2047 = false;
                    break;
                }
                is_base64 = matches!(part[0], b'b' | b'B');
            }
            3 => {
                let mut decoded = Vec::new();
                let ok = if is_base64 {
                    host.base64_decode(part, &mut decoded)
                } else {
                    decode_q(part, &mut decoded)
                };
                if !ok || (!decoded.is_empty() && !host.convert_to_utf8(&decoded, charset, out)) {
                    return None;
                }
            }
            4 => {
                if part != b"=" {
                    return None;
                }
            }
            _ => return None,
        }
    }

    if is_rfc2047 {
        // Ending prematurely with '?' or with an extra '?' is an error.
        if word.last() != Some(&b'=') {
            return None;
        }
        *flags |= self::flags::HAS_RFC2047_ENCODED_STRINGS;
        return Some(true);
    }

    // What IE6/7 does: %-escaped UTF-8.
    out.truncate(start);
    if percent_decode_into(word, out) {
        *flags |= self::flags::HAS_PERCENT_ENCODED_STRINGS;
    }
    if is_utf8(&out[start..]) {
        Some(false)
    } else {
        None
    }
}

/// Decodes a `filename` value, which may be a mix of plain, RFC 2047 encoded,
/// percent-encoded and non-ASCII words. Returns `None` on failure, in which
/// case nothing is added to `flags`.
fn decode_filename_value(
    input: &[u8],
    referrer_charset: &[u8],
    host: &dyn Host,
    flags: &mut i32,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut value_flags = 0;
    let mut previous_was_rfc2047 = true;
    let mut word_start = None;
    // Each whitespace byte is a separator. It becomes a space unless the
    // preceding word was an encoded-word, so adjacent encoded-words join up.
    for i in 0..=input.len() {
        let is_ws = match input.get(i) {
            Some(&c) => matches!(c, b' ' | b'\t' | b'\n' | b'\r'),
            None => true,
        };
        if !is_ws {
            word_start.get_or_insert(i);
            continue;
        }
        if let Some(start) = word_start.take() {
            previous_was_rfc2047 =
                decode_word(&input[start..i], referrer_charset, host, &mut out, &mut value_flags)?;
        }
        if i < input.len() && !previous_was_rfc2047 {
            out.push(b' ');
        }
    }
    if !out.is_empty() {
        *flags |= value_flags;
    }
    Some(out)
}

/// Decodes an RFC 5987 `ext-value`: `charset "'" [ language ] "'" value-chars`.
/// Returns an empty vector if it is malformed.
fn decode_ext_value(raw: &[u8], host: &dyn Host) -> Vec<u8> {
    if raw.contains(&b'"') {
        return Vec::new();
    }
    let mut parts = raw.splitn(4, |&c| c == b'\'');
    let (Some(charset), Some(_language), Some(value), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Vec::new();
    };
    // An RFC 5987 value must be ASCII.
    if charset.is_empty() || value.is_empty() || !value.is_ascii() {
        return Vec::new();
    }
    let mut unescaped = Vec::new();
    percent_decode_into(value, &mut unescaped);
    let mut out = Vec::new();
    host.convert_to_utf8_and_normalize(&unescaped, charset, &mut out);
    out
}

// --- Header parsing -------------------------------------------------------

/// Parses the disposition-type, if there is one, into `result`. Returns the
/// rest of the header: the parameters.
fn consume_disposition_type<'a>(header: &'a [u8], result: &mut ContentDisposition) -> &'a [u8] {
    let semicolon = header.iter().position(|&c| c == b';');
    let ty = trim_lws(&header[..semicolon.unwrap_or(header.len())]);
    // If the type isn't a valid token, the header is malformed, and the first
    // bytes are treated as a parameter rather than a disposition-type.
    if !is_token(ty) {
        return header;
    }
    result.parse_result_flags |= flags::HAS_DISPOSITION_TYPE;
    result.is_attachment = true;
    if ty.eq_ignore_ascii_case(b"inline") {
        result.is_attachment = false;
    } else if !ty.eq_ignore_ascii_case(b"attachment") {
        result.parse_result_flags |= flags::HAS_UNKNOWN_DISPOSITION_TYPE;
    }
    match semicolon {
        Some(i) => &header[i + 1..],
        None => b"",
    }
}

/// Parses one `Content-Disposition` header value (RFC 6266).
///
/// `referrer_charset` is used for non-ASCII `filename` values that are not
/// UTF-8.
pub fn parse(header: &[u8], referrer_charset: &[u8], host: &dyn Host) -> ContentDisposition {
    let mut result = ContentDisposition::default();
    let params = consume_disposition_type(header, &mut result);

    let mut filename = Vec::new();
    let mut ext_filename = Vec::new();
    for param in (Params { s: params, pos: 0 }) {
        if filename.is_empty() && param.name.eq_ignore_ascii_case(b"filename") {
            if let Some(f) = decode_filename_value(
                &param.value(),
                referrer_charset,
                host,
                &mut result.parse_result_flags,
            ) {
                filename = f;
            }
            if !filename.is_empty() {
                result.parse_result_flags |= flags::HAS_FILENAME;
            }
        } else if ext_filename.is_empty() && param.name.eq_ignore_ascii_case(b"filename*") {
            ext_filename = decode_ext_value(param.raw_value, host);
            if !ext_filename.is_empty() {
                result.parse_result_flags |= flags::HAS_EXT_FILENAME;
            }
        }
    }

    if filename.first() == Some(&b'\'') {
        result.parse_result_flags |= flags::HAS_SINGLE_QUOTED_FILENAME;
    }
    result.filename = if ext_filename.is_empty() { filename } else { ext_filename };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host that knows UTF-8 and ISO-8859-1, and treats the native charset
    /// as ISO-8859-1 too.
    struct TestHost;

    fn latin1_to_utf8(text: &[u8], out: &mut Vec<u8>) {
        for &b in text {
            let mut buf = [0u8; 4];
            out.extend_from_slice(char::from(b).encode_utf8(&mut buf).as_bytes());
        }
    }

    impl Host for TestHost {
        fn base64_decode(&self, input: &[u8], out: &mut Vec<u8>) -> bool {
            fn v(c: u8) -> Option<u32> {
                Some(match c {
                    b'A'..=b'Z' => c - b'A',
                    b'a'..=b'z' => c - b'a' + 26,
                    b'0'..=b'9' => c - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                } as u32)
            }
            if input.len() % 4 != 0 {
                return false;
            }
            let mut s = input;
            while let [rest @ .., b'='] = s {
                s = rest;
            }
            let mut acc = 0u32;
            let mut bits = 0;
            for &c in s {
                let Some(x) = v(c) else { return false };
                acc = (acc << 6) | x;
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    out.push((acc >> bits) as u8);
                }
            }
            true
        }
        fn convert_to_utf8(&self, text: &[u8], charset: &[u8], out: &mut Vec<u8>) -> bool {
            if charset.eq_ignore_ascii_case(b"utf-8") && std::str::from_utf8(text).is_ok() {
                out.extend_from_slice(text);
                true
            } else if charset.eq_ignore_ascii_case(b"iso-8859-1") {
                latin1_to_utf8(text, out);
                true
            } else {
                false
            }
        }
        fn convert_to_utf8_and_normalize(
            &self,
            text: &[u8],
            charset: &[u8],
            out: &mut Vec<u8>,
        ) -> bool {
            self.convert_to_utf8(text, charset, out)
        }
        fn legacy_to_utf8(&self, word: &[u8], referrer_charset: &[u8], out: &mut Vec<u8>) {
            if referrer_charset.is_empty() || !self.convert_to_utf8(word, referrer_charset, out) {
                latin1_to_utf8(word, out);
            }
        }
    }

    fn p(header: &str) -> (bool, String, i32) {
        let r = parse(header.as_bytes(), b"", &TestHost);
        (r.is_attachment, String::from_utf8(r.filename).unwrap(), r.parse_result_flags)
    }

    use flags::*;

    #[test]
    fn disposition_type() {
        assert_eq!(p(""), (false, "".into(), 0));
        assert_eq!(p("inline"), (false, "".into(), HAS_DISPOSITION_TYPE));
        assert_eq!(p(" ATTACHMENT ;"), (true, "".into(), HAS_DISPOSITION_TYPE));
        assert_eq!(
            p("foo"),
            (true, "".into(), HAS_DISPOSITION_TYPE | HAS_UNKNOWN_DISPOSITION_TYPE)
        );
        // Not a token: treated as parameters.
        assert_eq!(p("filename=a.txt"), (false, "a.txt".into(), HAS_FILENAME));
    }

    #[test]
    fn plain_and_quoted_filenames() {
        let f = HAS_DISPOSITION_TYPE | HAS_FILENAME;
        assert_eq!(p("attachment; filename=abc.txt"), (true, "abc.txt".into(), f));
        assert_eq!(p("attachment; filename=\"a b.txt\""), (true, "a b.txt".into(), f));
        assert_eq!(p("attachment; filename=\"a\\\"b\""), (true, "a\"b".into(), f));
        assert_eq!(p("attachment; filename=\"abc.txt"), (true, "abc.txt".into(), f));
        assert_eq!(p("attachment; filename=\"a;b.txt\""), (true, "a;b.txt".into(), f));
        // Each whitespace byte becomes a space; runs are not collapsed.
        assert_eq!(p("attachment; filename=\"a  b\""), (true, "a  b".into(), f));
        assert_eq!(
            p("attachment; filename='x'"),
            (true, "'x'".into(), f | HAS_SINGLE_QUOTED_FILENAME)
        );
        // The first non-empty filename wins.
        assert_eq!(p("attachment; filename=; filename=b"), (true, "".into(), HAS_DISPOSITION_TYPE));
        assert_eq!(p("attachment; filename=\"\"; filename=b"), (true, "b".into(), f));
        // A malformed parameter stops parsing.
        assert_eq!(p("attachment; =x; filename=b"), (true, "".into(), HAS_DISPOSITION_TYPE));
    }

    #[test]
    fn encoded_words() {
        let f = HAS_DISPOSITION_TYPE | HAS_FILENAME;
        assert_eq!(
            p("attachment; filename==?utf-8?q?a=C3=A9_b?="),
            (true, "a\u{e9} b".into(), f | HAS_RFC2047_ENCODED_STRINGS)
        );
        assert_eq!(
            p("attachment; filename=\"=?iso-8859-1?B?6Q==?= =?utf-8?Q?x?=\""),
            (true, "\u{e9}x".into(), f | HAS_RFC2047_ENCODED_STRINGS)
        );
        assert_eq!(
            p("attachment; filename=a%20b.txt"),
            (true, "a b.txt".into(), f | HAS_PERCENT_ENCODED_STRINGS)
        );
        // Not UTF-8 after percent-decoding: rejected.
        assert_eq!(p("attachment; filename=a%FF"), (true, "".into(), HAS_DISPOSITION_TYPE));
        // Bad Q encoding.
        assert_eq!(
            p("attachment; filename==?utf-8?q?=Z?="),
            (true, "".into(), HAS_DISPOSITION_TYPE)
        );
        // Trailing junk after an encoded-word.
        assert_eq!(
            p("attachment; filename==?utf-8?q?a?==x"),
            (true, "".into(), HAS_DISPOSITION_TYPE)
        );
        // Quirk preserved: a lone '=' is an empty encoded-word.
        assert_eq!(
            p("attachment; filename=\"= a\""),
            (true, "a".into(), f | HAS_RFC2047_ENCODED_STRINGS)
        );
    }

    #[test]
    fn non_ascii() {
        let f = HAS_DISPOSITION_TYPE | HAS_FILENAME | HAS_NON_ASCII_STRINGS;
        assert_eq!(p("attachment; filename=\"\u{e9}.txt\""), (true, "\u{e9}.txt".into(), f));
        let r = parse(b"attachment; filename=\xe9.txt", b"", &TestHost);
        assert_eq!(r.filename, "\u{e9}.txt".as_bytes());
        assert_eq!(r.parse_result_flags, f);
    }

    #[test]
    fn ext_filename() {
        let f = HAS_DISPOSITION_TYPE | HAS_EXT_FILENAME;
        assert_eq!(p("attachment; filename*=UTF-8''%C3%A9.txt"), (true, "\u{e9}.txt".into(), f));
        assert_eq!(
            p("attachment; filename=a.txt; filename*=iso-8859-1'en'%E9.txt"),
            (true, "\u{e9}.txt".into(), f | HAS_FILENAME)
        );
        // Malformed ext-values are ignored.
        for bad in ["UTF-8'%C3%A9", "'x'y", "utf-8''", "\"utf-8''x\"", "utf-8''x'y", "bogus''x"] {
            let h = format!("attachment; filename=a; filename*={bad}");
            assert_eq!(p(&h), (true, "a".into(), HAS_DISPOSITION_TYPE | HAS_FILENAME), "{bad}");
        }
    }

    #[test]
    fn first_value_respects_quotes() {
        assert_eq!(
            first_value(b" attachment; filename=\"a,b\" , x"),
            b"attachment; filename=\"a,b\""
        );
        assert_eq!(first_value(b""), b"");
        assert_eq!(first_value(b",x"), b"");
    }

    #[test]
    fn utf8_check_rejects_noncharacters() {
        assert!(is_utf8("a\u{e9}".as_bytes()));
        assert!(!is_utf8("\u{fdd0}".as_bytes()));
        assert!(!is_utf8("\u{1fffe}".as_bytes()));
        assert!(!is_utf8(b"\xed\xa0\x80"));
    }
}
