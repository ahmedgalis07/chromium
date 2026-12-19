// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust parsing of `data:` URLs, behind `net::DataURL` (data_url.h).
//!
//! This module has no FFI dependency, so it can be unit tested with plain
//! `cargo test`. `data_url_rust.rs` is the `cxx` bridge that exposes it to
//! C++.
//!
//! The parse never allocates in the common case (no MIME type parameters):
//! the result borrows from the input, and the caller writes it out with
//! [`Metadata::write_mime_type`] directly into its own buffer.
//!
//! Base64 decoding of the body stays with the caller (it uses SIMD decoders
//! in C++). For non-base64 bodies, [`unescape_body_in_place`] does the
//! whitespace stripping and percent-decoding in place, in the caller's copy
//! of the body.

const BASE64_TAG: &[u8] = b"base64";
const CHARSET_TAG: &[u8] = b"charset=";
const TEXT_PLAIN: &[u8] = b"text/plain";
const US_ASCII: &[u8] = b"US-ASCII";

/// Matches `base::IsAsciiWhitespace` and `base::kWhitespaceASCII`.
#[inline]
fn is_ascii_whitespace(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | b' ')
}

/// Matches `base::TrimWhitespaceASCII(s, TRIM_ALL)`.
fn trim_ascii_whitespace(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| !is_ascii_whitespace(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|&c| !is_ascii_whitespace(c)).map_or(start, |i| i + 1);
    &s[start..end]
}

/// One bit per byte value: set for RFC 7230 `tchar`. Matches
/// `net::HttpUtil::IsTokenChar`.
const TOKEN_CHARS: [u64; 4] = {
    let mut mask = [0u64; 4];
    let mut i = 0;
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
            mask[i >> 6] |= 1 << (i & 63);
        }
        i += 1;
    }
    mask
};

#[inline]
fn is_token_char(c: u8) -> bool {
    (TOKEN_CHARS[(c >> 6) as usize] >> (c & 63)) & 1 != 0
}

/// Matches `net::HttpUtil::IsToken`: non-empty and all `tchar`.
pub fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&c| is_token_char(c))
}

/// Matches `net::ParseMimeTypeWithoutParameter(s, nullptr, nullptr)` for
/// input that has no leading or trailing ASCII whitespace (which is always
/// the case here, since the MIME type is trimmed): exactly one `/`, with a
/// token on each side. Case does not matter.
fn is_valid_mime_type_without_parameter(s: &[u8]) -> bool {
    let mut parts = s.splitn(3, |&c| c == b'/');
    match (parts.next(), parts.next(), parts.next()) {
        // Whitespace is not a token char, so the C++ code's trimming of the
        // leading side of the type and the trailing side of the subtype
        // cannot turn an invalid part into a valid one here.
        (Some(top), Some(sub), None) => is_token(top) && is_token(sub),
        _ => false,
    }
}

#[inline]
fn starts_with_ignore_ascii_case(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// The `charset` output of a parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charset<'a> {
    None,
    UsAscii,
    /// A token taken from the URL, unchanged.
    Value(&'a [u8]),
}

impl<'a> Charset<'a> {
    pub fn as_bytes(&self) -> &'a [u8] {
        match *self {
            Charset::None => b"",
            Charset::UsAscii => US_ASCII,
            Charset::Value(v) => v,
        }
    }

    fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

/// The MIME type essence (`type/subtype`) of a parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Essence<'a> {
    TextPlain,
    /// Taken from the URL; written out lowercased.
    FromUrl(&'a [u8]),
}

/// A MIME type parameter kept in the output. `needs_closing_quote` is set
/// for a value that opens a quote but does not close it (`a="word`), which
/// is written out as `a="word"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Parameter<'a> {
    text: &'a [u8],
    needs_closing_quote: bool,
}

/// The parsed header (everything before the first `,`) of a data URL.
#[derive(Debug, PartialEq, Eq)]
pub struct Metadata<'a> {
    essence: Essence<'a>,
    /// Only filled when MIME type parameters are preserved.
    parameters: Vec<Parameter<'a>>,
    /// A charset value with a leading space, written out as
    /// `;charset="<value>"` after the other parameters.
    quoted_charset: Option<&'a [u8]>,
    pub charset: Charset<'a>,
    pub base64: bool,
    /// The undecoded body: everything after the first `,`.
    pub body: &'a [u8],
}

impl<'a> Metadata<'a> {
    /// Length of the bytes `write_mime_type` writes.
    pub fn mime_type_len(&self) -> usize {
        let mut n = match self.essence {
            Essence::TextPlain => TEXT_PLAIN.len(),
            Essence::FromUrl(s) => s.len(),
        };
        for p in &self.parameters {
            n += 1 + p.text.len() + p.needs_closing_quote as usize;
        }
        if let Some(q) = self.quoted_charset {
            n += b";charset=\"".len() + q.len() + 1;
        }
        n
    }

    /// Writes the resulting MIME type, a lowercase essence followed by any
    /// preserved parameters, as a series of byte slices.
    pub fn write_mime_type(&self, mut put: impl FnMut(&[u8])) {
        match self.essence {
            Essence::TextPlain => put(TEXT_PLAIN),
            Essence::FromUrl(s) => {
                // Lowercase in small stack chunks rather than allocating.
                let mut buf = [0u8; 64];
                for chunk in s.chunks(buf.len()) {
                    let out = &mut buf[..chunk.len()];
                    out.copy_from_slice(chunk);
                    out.make_ascii_lowercase();
                    put(out);
                }
            }
        }
        for p in &self.parameters {
            put(b";");
            put(p.text);
            if p.needs_closing_quote {
                put(b"\"");
            }
        }
        if let Some(q) = self.quoted_charset {
            put(b";charset=\"");
            put(q);
            put(b"\"");
        }
    }

    /// The MIME type as one buffer.
    #[cfg(test)]
    pub fn mime_type(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.mime_type_len());
        self.write_mime_type(|s| v.extend_from_slice(s));
        v
    }

    /// Whether whitespace is removed from a non-base64 body when the
    /// enterprise "remove whitespace" switch is on: everything except
    /// `text/*` and types mentioning `xml`, judged on the whole resulting
    /// MIME type, parameters included.
    pub fn strips_whitespace(&self) -> bool {
        let lower_essence_has = |needle: &[u8]| match self.essence {
            Essence::TextPlain => contains(TEXT_PLAIN, needle),
            Essence::FromUrl(s) => s.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle)),
        };
        let is_text = match self.essence {
            Essence::TextPlain => true,
            Essence::FromUrl(s) => starts_with_ignore_ascii_case(s, b"text/"),
        };
        // `xml` cannot straddle two pieces of the MIME type, since every
        // join is a `;`, a `"` or `charset="`.
        let has_xml = lower_essence_has(b"xml")
            || self.parameters.iter().any(|p| contains(p.text, b"xml"))
            || self.quoted_charset.is_some_and(|q| contains(q, b"xml"));
        !(is_text || has_xml)
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Iterates over the `;`-separated tokens of a data URL header, each trimmed
/// of ASCII whitespace, empty ones included. Matches
/// `base::SplitStringPiece(header, ";", TRIM_WHITESPACE, SPLIT_WANT_ALL)`,
/// including yielding nothing for an empty header.
fn header_tokens(header: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> + Clone {
    let empty = header.is_empty();
    header.split(|&c| c == b';').filter(move |_| !empty).map(trim_ascii_whitespace)
}

/// Parses a `data:` URL, given its content (the URL after `data:`, without
/// the fragment).
///
/// `preserve_parameters` selects the behavior of the
/// `DataUrlMimeTypeParameterPreservation` feature. Returns `None` when the
/// URL is invalid, as `net::DataURL::Parse` returns false.
pub fn parse(content: &[u8], preserve_parameters: bool) -> Option<Metadata<'_>> {
    let comma = content.iter().position(|&c| c == b',')?;
    let (header, body) = (&content[..comma], &content[comma + 1..]);

    let mut tokens = header_tokens(header);
    let essence = tokens.next().unwrap_or(b"");
    let has_essence = !essence.is_empty();
    // `tokens` now holds the parameters.

    let mut meta = Metadata {
        essence: Essence::FromUrl(essence),
        parameters: Vec::new(),
        quoted_charset: None,
        charset: Charset::None,
        base64: false,
        body,
    };

    if preserve_parameters {
        parse_parameters_preserving(tokens, &mut meta)?;
    } else {
        parse_parameters_legacy(tokens, &mut meta)?;
    }

    if !has_essence {
        meta.essence = Essence::TextPlain;
        if preserve_parameters {
            // "data:;x=y,X" gets "text/plain;x=y" without a default charset.
            if meta.charset.is_empty() && meta.parameters.is_empty() {
                let token_count = header_tokens(header).count();
                if token_count <= 1 || (token_count == 2 && meta.base64) {
                    meta.charset = Charset::UsAscii;
                }
            }
        } else if meta.charset.is_empty() {
            // RFC 2397: an explicit charset is used even without a MIME type.
            meta.charset = Charset::UsAscii;
        }
    } else if !is_valid_mime_type_without_parameter(essence) {
        // Fall back to the default as recommended in RFC 2045 when the media
        // type is invalid, and ignore the charset. `base64` is kept: per the
        // Fetch Standard, base64 detection comes before MIME type
        // validation, so "data:image;base64,..." still decodes. A quoted
        // charset is also kept, as the C++ code always did.
        meta.essence = Essence::TextPlain;
        meta.charset = Charset::UsAscii;
        meta.parameters.clear();
    }

    Some(meta)
}

/// Legacy behavior: only `base64` and the first `charset=` are looked at, and
/// no parameter is kept in the MIME type.
fn parse_parameters_legacy<'a>(
    tokens: impl Iterator<Item = &'a [u8]>,
    meta: &mut Metadata<'a>,
) -> Option<()> {
    for token in tokens {
        if !meta.base64 && token.eq_ignore_ascii_case(BASE64_TAG) {
            meta.base64 = true;
        } else if meta.charset.is_empty() && starts_with_ignore_ascii_case(token, CHARSET_TAG) {
            let value = &token[CHARSET_TAG.len()..];
            // RFC 2045 and RFC 2397 only require a token.
            if !is_token(value) {
                return None;
            }
            meta.charset = Charset::Value(value);
        }
    }
    Some(())
}

/// Parameter-preserving behavior (Fetch Standard data: URL processor). Keeps
/// every `name=value` parameter in the MIME type, and `base64` only counts as
/// the last token.
fn parse_parameters_preserving<'a>(
    tokens: impl DoubleEndedIterator<Item = &'a [u8]> + Clone,
    meta: &mut Metadata<'a>,
) -> Option<()> {
    let mut params = tokens.clone();
    if tokens.last().is_some_and(|t| t.eq_ignore_ascii_case(BASE64_TAG)) {
        meta.base64 = true;
        params.next_back();
    }

    for token in params {
        let Some(equals) = token.iter().position(|&c| c == b'=') else {
            continue;
        };
        if starts_with_ignore_ascii_case(token, CHARSET_TAG) {
            parse_charset_parameter(&token[CHARSET_TAG.len()..], meta)?;
        } else {
            let name = &token[..equals];
            // Skip names that are empty or end in a space (invalid syntax).
            if name.last().is_none_or(|&c| c == b' ') {
                continue;
            }
            let value = &token[equals + 1..];
            // A value split at a `,` inside quotes, such as the `"` of
            // `data:text/plain;a=",",X`, is closed with a quote per the
            // Fetch Standard.
            let opens_quote = value.first() == Some(&b'"');
            let closes_quote = value.len() >= 2 && value.last() == Some(&b'"');
            meta.parameters
                .push(Parameter { text: token, needs_closing_quote: opens_quote && !closes_quote });
        }
    }
    Some(())
}

/// Handles the value after `charset=`. Fails only for a non-empty value that
/// is not a token (after unquoting). The first valid value becomes the
/// charset output; a value with a leading space is instead quoted in the
/// MIME type (the last such value wins).
fn parse_charset_parameter<'a>(value: &'a [u8], meta: &mut Metadata<'a>) -> Option<()> {
    let Some(&first) = value.first() else {
        return Some(()); // An empty charset is skipped.
    };
    let unquoted = if value.len() >= 2 && first == b'"' && value[value.len() - 1] == b'"' {
        &value[1..value.len() - 1]
    } else {
        value
    };
    if unquoted.first() == Some(&b' ') {
        meta.quoted_charset = Some(unquoted);
        return Some(());
    }
    if !is_token(unquoted) {
        return None;
    }
    if meta.charset.is_empty() {
        meta.charset = Charset::Value(unquoted);
    }
    Some(())
}

/// Returns the index of the first `needle` in `haystack`. Bodies can be
/// megabytes long, so this checks 32 bytes per step with a branch-free inner
/// loop, which the compiler vectorizes (like `memchr`).
fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    const CHUNK: usize = 32;
    let mut chunks = haystack.chunks_exact(CHUNK);
    let mut offset = 0;
    for chunk in &mut chunks {
        if chunk.iter().fold(false, |found, &c| found | (c == needle)) {
            break;
        }
        offset += CHUNK;
    }
    haystack[offset..].iter().position(|&c| c == needle).map(|i| offset + i)
}

#[inline]
fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes a non-base64 body in place, given a copy of it in `buf`, and
/// returns its decoded length (never more than `buf.len()`).
///
/// With `strip_whitespace`, ASCII whitespace is first removed, so that
/// `%2 0` decodes to a space, as in the C++ code. Then every `%XX` with two
/// hex digits becomes that byte, matching
/// `base::UnescapeBinaryURLComponent(body, UnescapeRule::NORMAL)`.
pub fn unescape_body_in_place(out: &mut [u8], strip_whitespace: bool) -> usize {
    let len = if strip_whitespace {
        let mut n = 0;
        for r in 0..out.len() {
            let c = out[r];
            if !is_ascii_whitespace(c) {
                out[n] = c;
                n += 1;
            }
        }
        n
    } else {
        out.len()
    };
    // Bytes past `len` are leftovers of the stripping.
    let out = &mut out[..len];
    let Some(first_percent) = find_byte(out, b'%') else {
        return len;
    };
    // Decode in place: the write index never passes the read index. Runs of
    // bytes between escapes move with one `copy_within` each.
    let mut w = first_percent;
    let mut r = first_percent;
    loop {
        // Here out[r] is a '%'.
        let escaped = match out.get(r + 1..r + 3) {
            Some(&[hi, lo]) => hex_value(hi).zip(hex_value(lo)),
            _ => None,
        };
        if let Some((hi, lo)) = escaped {
            out[w] = (hi << 4) | lo;
            r += 3;
        } else {
            out[w] = b'%';
            r += 1;
        }
        w += 1;
        let run = find_byte(&out[r..len], b'%').unwrap_or(len - r);
        out.copy_within(r..r + run, w);
        w += run;
        r += run;
        if r == len {
            return w;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Parsed {
        mime: String,
        charset: String,
        base64: bool,
        body: Vec<u8>,
    }

    fn run(url: &str, preserve: bool, strip_flag: bool) -> Option<Parsed> {
        let content = url.strip_prefix("data:").unwrap().as_bytes();
        let meta = parse(content, preserve)?;
        let mut body = meta.body.to_vec();
        let n = if meta.base64 {
            body.len()
        } else {
            unescape_body_in_place(&mut body, strip_flag && meta.strips_whitespace())
        };
        body.truncate(n);
        Some(Parsed {
            mime: String::from_utf8(meta.mime_type()).unwrap(),
            charset: String::from_utf8(meta.charset.as_bytes().to_vec()).unwrap(),
            base64: meta.base64,
            body,
        })
    }

    fn check(url: &str, preserve: bool, mime: &str, charset: &str, body: &str) {
        let p = run(url, preserve, false).unwrap_or_else(|| panic!("{url} failed"));
        assert_eq!(p.mime, mime, "{url}");
        assert_eq!(p.charset, charset, "{url}");
        if !p.base64 {
            assert_eq!(p.body, body.as_bytes(), "{url}");
        }
    }

    fn check_both(url: &str, mime: &str, charset: &str, body: &str) {
        check(url, false, mime, charset, body);
        check(url, true, mime, charset, body);
    }

    fn fails(url: &str, preserve: bool) {
        assert!(run(url, preserve, false).is_none(), "{url} should fail");
    }

    #[test]
    fn needs_comma() {
        fails("data:", false);
        fails("data:text/plain", true);
    }

    #[test]
    fn defaults() {
        check_both("data:,", "text/plain", "US-ASCII", "");
        check_both("data:,hello", "text/plain", "US-ASCII", "hello");
        check_both("data:;base64,aGk=", "text/plain", "US-ASCII", "");
        check_both("data: ,x", "text/plain", "US-ASCII", "x");
    }

    #[test]
    fn mime_type_is_lowercased() {
        check_both("data:Text/HTML,x", "text/html", "", "x");
        let long = format!("data:A/{},x", "B".repeat(150));
        check_both(&long, &format!("a/{}", "b".repeat(150)), "", "x");
    }

    #[test]
    fn invalid_mime_type_falls_back() {
        check_both("data:image,x", "text/plain", "US-ASCII", "x");
        check_both("data:a/b/c;charset=utf-8,x", "text/plain", "US-ASCII", "x");
        check_both("data:a /b,x", "text/plain", "US-ASCII", "x");
        let p = run("data:image;base64,aGk=", true, false).unwrap();
        assert!(p.base64);
    }

    #[test]
    fn charset() {
        check_both("data:text/plain;charset=utf-8,x", "text/plain", "utf-8", "x");
        check("data:;charset=utf-8,x", false, "text/plain", "utf-8", "x");
        check("data:;charset=utf-8,x", true, "text/plain", "utf-8", "x");
        fails("data:text/plain;charset=a@b,x", false);
        fails("data:text/plain;charset=a@b,x", true);
        // Legacy: an empty charset is not a token.
        fails("data:text/plain;charset=,x", false);
        check("data:text/plain;charset=,x", true, "text/plain", "", "x");
    }

    #[test]
    fn charset_quoting() {
        check("data:text/plain;charset=\"utf-8\",x", true, "text/plain", "utf-8", "x");
        check("data:text/plain;charset=\" foo\",x", true, "text/plain;charset=\" foo\"", "", "x");
        check("data:text/plain;charset= foo,x", true, "text/plain;charset=\" foo\"", "", "x");
        fails("data:text/plain;charset=\",x", true);
        // The first valid charset wins.
        check("data:text/plain;charset=a;charset=b,x", true, "text/plain", "a", "x");
        check("data:text/plain;charset=a;charset=b,x", false, "text/plain", "a", "x");
        // Quoted charset survives an invalid MIME type.
        check("data:bad;charset= foo,x", true, "text/plain;charset=\" foo\"", "US-ASCII", "x");
    }

    #[test]
    fn parameters() {
        check("data:text/plain;a=b;c=d,x", true, "text/plain;a=b;c=d", "", "x");
        check("data:text/plain;a=b,x", false, "text/plain", "", "x");
        check("data:;x=y,X", true, "text/plain;x=y", "", "X");
        check("data:text/plain;a=\",\",X", true, "text/plain;a=\"\"", "", "\",X");
        check("data:text/plain;noequals;=v;n =v,x", true, "text/plain", "", "x");
        check("data:text/plain;A=B,x", true, "text/plain;A=B", "", "x");
        check("data:bad;a=b,x", true, "text/plain", "US-ASCII", "x");
    }

    #[test]
    fn base64_position() {
        assert!(run("data:text/plain;base64;a=b,x", false, false).unwrap().base64);
        assert!(!run("data:text/plain;base64;a=b,x", true, false).unwrap().base64);
        assert!(run("data:text/plain;a=b;BASE64,x", true, false).unwrap().base64);
        // "data:;base64" alone has no MIME type: two tokens, base64 last.
        check("data:;base64,", true, "text/plain", "US-ASCII", "");
        check("data:;a;base64,", true, "text/plain", "", "");
        check("data:;a;base64,", false, "text/plain", "US-ASCII", "");
    }

    #[test]
    fn body_unescaping() {
        check_both("data:,a%20b%2", "text/plain", "US-ASCII", "a b%2");
        check_both("data:,%zz%41%4", "text/plain", "US-ASCII", "%zzA%4");
        check_both("data:,%%41", "text/plain", "US-ASCII", "%A");
        check_both("data:, a b ", "text/plain", "US-ASCII", " a b ");
    }

    #[test]
    fn whitespace_stripping() {
        let p = run("data:image/png,a %2 0b", true, true).unwrap();
        assert_eq!(p.body, b"a b");
        // Leftover bytes after stripping are not decoded.
        let p = run("data:image/png,x %4", true, true).unwrap();
        assert_eq!(p.body, b"x%4");
        let p = run("data:text/html,a b", true, true).unwrap();
        assert_eq!(p.body, b"a b");
        let p = run("data:image/svg+xml,a b", true, true).unwrap();
        assert_eq!(p.body, b"a b");
        let p = run("data:image/png;x=xml,a b", true, true).unwrap();
        assert_eq!(p.body, b"a b");
        let p = run("data:IMAGE/SVG+XML,a b", true, true).unwrap();
        assert_eq!(p.body, b"a b");
        // An invalid MIME type becomes text/plain, which keeps whitespace.
        let p = run("data:bad,a b", true, true).unwrap();
        assert_eq!(p.body, b"a b");
    }

    #[test]
    fn find_byte_matches_position() {
        for len in [0, 1, 31, 32, 33, 64, 100] {
            for at in 0..=len {
                let mut v = vec![b'a'; len];
                if at < len {
                    v[at] = b'%';
                }
                assert_eq!(find_byte(&v, b'%'), v.iter().position(|&c| c == b'%'), "{len} {at}");
            }
        }
    }

    #[test]
    fn token_chars() {
        assert!(is_token(b"abc-1.2_~!#$%&'*+^`|"));
        for c in b"()<>@,;:\\\"/[]?={} \t\x7f\x80\x00" {
            assert!(!is_token(&[*c]), "{c}");
        }
        assert!(!is_token(b""));
    }
}
