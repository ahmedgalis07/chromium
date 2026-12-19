// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of the URL and HTML escaping routines behind
//! `base/strings/escape.h`.
//!
//! This module has no FFI dependencies so that it can be unit tested on its
//! own. The `cxx` bridge in `escape_rust.rs` exposes it to C++.
//!
//! Every function that produces output follows a "size, then fill" contract:
//! the caller first asks for the exact (escaping) or maximum (unescaping)
//! output size, allocates once, and then lets Rust fill the buffer in place.
//! That avoids both reallocation while growing and the over-reservation the
//! previous C++ implementation did (it reserved 3x the input for every
//! escape, even when nothing needed escaping).

/// A 256-bit set of bytes. Bit `c` is set when byte `c` must be escaped.
#[derive(Clone, Copy)]
pub struct Charmap([u32; 8]);

impl Charmap {
    #[inline(always)]
    pub const fn contains(&self, c: u8) -> bool {
        (self.0[(c >> 5) as usize] & (1u32 << (c & 31))) != 0
    }
}

// The bit patterns below are copied verbatim from the previous C++
// implementation so that behavior is byte-for-byte identical.

/// Everything except alphanumerics and -._~ (RFC 3986 unreserved).
pub const UNRESERVED: Charmap = Charmap([
    0xffffffff, 0xfc009fff, 0x78000001, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
]);

/// Everything except alphanumerics and !'()*-._~ (RFC 2396).
pub const QUERY: Charmap = Charmap([
    0xffffffff, 0xfc00987d, 0x78000001, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
]);

/// Non-printable, non-7bit, and (including space) "#%:<>?[\]^`{|}
pub const PATH: Charmap = Charmap([
    0xffffffff, 0xd400002d, 0x78000000, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
]);

/// Non-printable, non-7bit, and (including space) "#%<>[\]^`{|}
pub const NSURL: Charmap = Charmap([
    0xffffffff, 0x5000002d, 0x78000000, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
]);

/// Non-printable, non-7bit, and (including space) ?>=<;+'&%$#"![\]^`{|}
pub const URL_ENCODED: Charmap = Charmap([
    0xffffffff, 0xf80008fd, 0x78000001, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
]);

/// Non-7bit, as well as %.
pub const NON_ASCII_AND_PERCENT: Charmap = Charmap([
    0x00000000, 0x00000020, 0x00000000, 0x00000000, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
]);

/// Non-7bit.
pub const NON_ASCII: Charmap = Charmap([
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
]);

/// Everything except alphanumerics, the reserved characters (;/?:@&=+$,) and
/// !'()*-._~#[]
pub const EXTERNAL_HANDLER: Charmap = Charmap([
    0xffffffff, 0x50000025, 0x50000000, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
]);

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

#[inline(always)]
fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Returns the byte encoded by a `%XX` sequence starting at `index`, if any.
///
/// Mirrors the C++ `UnescapeUnsignedByteAtIndex`, including its bounds check.
#[inline(always)]
fn unescape_byte_at(text: &[u8], index: usize) -> Option<u8> {
    if index + 2 >= text.len() || text[index] != b'%' {
        return None;
    }
    let hi = hex_value(text[index + 1])?;
    let lo = hex_value(text[index + 2])?;
    Some(hi * 16 + lo)
}

#[inline(always)]
fn is_kept_escape(text: &[u8], i: usize) -> bool {
    text[i] == b'%'
        && i + 2 < text.len()
        && text[i + 1].is_ascii_hexdigit()
        && text[i + 2].is_ascii_hexdigit()
}

// Escaping -------------------------------------------------------------------

/// Returns the exact number of bytes `escape_into` will write.
pub fn escaped_len(text: &[u8], charmap: &Charmap, use_plus: bool, keep_escaped: bool) -> usize {
    let mut extra = 0usize;
    for (i, &c) in text.iter().enumerate() {
        if use_plus && c == b' ' {
            continue;
        }
        if keep_escaped && c == b'%' && is_kept_escape(text, i) {
            continue;
        }
        if charmap.contains(c) {
            extra += 2;
        }
    }
    text.len() + extra
}

/// Escapes `text` into `out`, which must be exactly `escaped_len(...)` bytes.
/// Returns the number of bytes written.
pub fn escape_into(
    text: &[u8],
    charmap: &Charmap,
    use_plus: bool,
    keep_escaped: bool,
    out: &mut [u8],
) -> usize {
    let mut o = 0usize;
    for (i, &c) in text.iter().enumerate() {
        if use_plus && c == b' ' {
            out[o] = b'+';
            o += 1;
        } else if keep_escaped && c == b'%' && is_kept_escape(text, i) {
            out[o] = b'%';
            o += 1;
        } else if charmap.contains(c) {
            out[o] = b'%';
            out[o + 1] = HEX_UPPER[(c >> 4) as usize];
            out[o + 2] = HEX_UPPER[(c & 0xf) as usize];
            o += 3;
        } else {
            out[o] = c;
            o += 1;
        }
    }
    o
}

/// Convenience wrapper for tests.
#[cfg(test)]
pub fn escape(text: &[u8], charmap: &Charmap, use_plus: bool, keep_escaped: bool) -> Vec<u8> {
    let mut out = vec![0u8; escaped_len(text, charmap, use_plus, keep_escaped)];
    let n = escape_into(text, charmap, use_plus, keep_escaped, &mut out);
    debug_assert_eq!(n, out.len());
    out
}

// HTML escaping --------------------------------------------------------------

#[inline(always)]
fn html_replacement(c: u32) -> Option<&'static [u8]> {
    match c {
        0x3C => Some(b"&lt;"),
        0x3E => Some(b"&gt;"),
        0x26 => Some(b"&amp;"),
        0x22 => Some(b"&quot;"),
        0x27 => Some(b"&#39;"),
        _ => None,
    }
}

/// A code unit of a narrow (`u8`) or wide (`u16`) string.
pub trait CodeUnit: Copy {
    fn to_u32(self) -> u32;
    fn from_ascii(b: u8) -> Self;
}

impl CodeUnit for u8 {
    #[inline(always)]
    fn to_u32(self) -> u32 {
        self as u32
    }
    #[inline(always)]
    fn from_ascii(b: u8) -> Self {
        b
    }
}

impl CodeUnit for u16 {
    #[inline(always)]
    fn to_u32(self) -> u32 {
        self as u32
    }
    #[inline(always)]
    fn from_ascii(b: u8) -> Self {
        b as u16
    }
}

/// Returns the exact number of code units `escape_for_html_into` will write.
pub fn escaped_for_html_len<T: CodeUnit>(text: &[T]) -> usize {
    text.iter().map(|&c| html_replacement(c.to_u32()).map_or(1, <[u8]>::len)).sum()
}

/// Escapes HTML-significant characters. `out` must be exactly
/// `escaped_for_html_len(text)` long. Returns the number of units written.
pub fn escape_for_html_into<T: CodeUnit>(text: &[T], out: &mut [T]) -> usize {
    let mut o = 0usize;
    for &c in text {
        match html_replacement(c.to_u32()) {
            Some(rep) => {
                for &b in rep {
                    out[o] = T::from_ascii(b);
                    o += 1;
                }
            }
            None => {
                out[o] = c;
                o += 1;
            }
        }
    }
    o
}

const HTML_ENTITIES: [(&[u8], u8); 5] =
    [(b"&lt;", b'<'), (b"&gt;", b'>'), (b"&amp;", b'&'), (b"&quot;", b'"'), (b"&#39;", b'\'')];

#[inline(always)]
fn starts_with_ascii<T: CodeUnit>(text: &[T], pat: &[u8]) -> bool {
    text.len() >= pat.len() && text.iter().zip(pat).all(|(&c, &p)| c.to_u32() == p as u32)
}

/// Unescapes `&lt; &gt; &amp; &quot; &#39;`. `out` must be at least
/// `text.len()` long; returns the number of units written.
///
/// This is a single linear pass. The C++ implementation it replaces did an
/// in-place `replace()` per entity, which is quadratic in the worst case.
/// Output is identical: in both, a replaced character is never re-examined, so
/// `&amp;lt;` becomes `&lt;`.
pub fn unescape_for_html_into<T: CodeUnit>(text: &[T], out: &mut [T]) -> usize {
    let mut i = 0usize;
    let mut o = 0usize;
    'outer: while i < text.len() {
        if text[i].to_u32() == b'&' as u32 {
            for (pat, rep) in HTML_ENTITIES {
                if starts_with_ascii(&text[i..], pat) {
                    out[o] = T::from_ascii(rep);
                    o += 1;
                    i += pat.len();
                    continue 'outer;
                }
            }
        }
        out[o] = text[i];
        o += 1;
        i += 1;
    }
    o
}

// URL unescaping -------------------------------------------------------------

/// Unescape rule bits. These must match `base::UnescapeRule` in escape.h.
/// The full set is listed, even if not all are referenced, to mirror C++.
#[allow(dead_code)]
pub mod rule {
    pub const NONE: u32 = 0;
    pub const NORMAL: u32 = 1 << 0;
    pub const SPACES: u32 = 1 << 1;
    pub const PATH_SEPARATORS: u32 = 1 << 2;
    pub const URL_SPECIAL_CHARS_EXCEPT_PATH_SEPARATORS: u32 = 1 << 3;
    pub const REPLACE_PLUS_WITH_SPACE: u32 = 1 << 4;
}

/// ASCII characters that are safe to unescape for normal URLs. See the long
/// comment on `kUrlUnescape` in the previous C++ implementation (and in
/// escape.h's history) for how this table was derived.
#[rustfmt::skip]
const URL_UNESCAPE: [bool; 128] = {
    const O: bool = false;
    const I: bool = true;
    [
    //  Null, control chars...
        O, O, O, O, O, O, O, O, O, O, O, O, O, O, O, O,
        O, O, O, O, O, O, O, O, O, O, O, O, O, O, O, O,
    // ' ' !  "  #  $  %  &  '  (  )  *  +  ,  -  .  /
        O, O, I, O, O, O, O, O, O, O, O, O, O, I, O, O,
    //  0  1  2  3  4  5  6  7  8  9  :  ;  <  =  >  ?
        I, I, I, I, I, I, I, I, I, I, O, O, I, O, I, O,
    //  @  A  B  C  D  E  F  G  H  I  J  K  L  M  N  O
        O, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I,
    //  P  Q  R  S  T  U  V  W  X  Y  Z  [  \  ]  ^  _
        I, I, I, I, I, I, I, I, I, I, I, O, O, O, O, I,
    //  `  a  b  c  d  e  f  g  h  i  j  k  l  m  n  o
        O, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I,
    //  p  q  r  s  t  u  v  w  x  y  z  {  |  }  ~  DEL
        I, I, I, I, I, I, I, I, I, I, I, O, O, O, I, O,
    ]
};

/// Returns whether `cp` may be unescaped under `rules`.
///
/// Non-ASCII code points are blocked if they can be used to spoof URLs (BiDi
/// controls, lookalike lock icons, invisible spaces, default-ignorables). The
/// list is kept in sync with, and was copied from, the previous C++ version.
pub fn should_unescape_code_point(rules: u32, cp: u32) -> bool {
    if cp < 0x80 {
        let c = cp as u8;
        return URL_UNESCAPE[c as usize]
            || (c == b' ' && rules & rule::SPACES != 0)
            || ((c == b'/' || c == b'\\') && rules & rule::PATH_SEPARATORS != 0)
            || (c > b' '
                && c != b'/'
                && c != b'\\'
                && rules & rule::URL_SPECIAL_CHARS_EXCEPT_PATH_SEPARATORS != 0);
    }

    !matches!(
        cp,
        // BiDi controls disallowed by RFC 3987 section 4.1.
        0x200E | 0x200F | 0x202A..=0x202E
        // Newer BiDi controls from UAX #9.
        | 0x061C | 0x2066..=0x2069
        // Lock icons that could imitate browser UI.
        | 0x1F50F | 0x1F510 | 0x1F512 | 0x1F513
        // Spaces, which can scroll text out of view.
        | 0x0085 | 0x00A0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029
        | 0x202F | 0x205F | 0x3000
        // Braille pattern blank renders as a space (crbug.com/1068531).
        | 0x2800
        // Default ignorables and format characters (crbug.com/824715).
        | 0x00AD | 0x034F | 0x0600..=0x0605 | 0x06DD | 0x070F | 0x08E2
        | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180E
        | 0x200B..=0x200D | 0x2060..=0x2065 | 0x206A..=0x206F | 0x3164
        | 0xFFF0..=0xFFF8 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0
        | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x13438
        | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF
    )
}

/// Tries to decode one percent-escaped UTF-8 character at `index`.
///
/// On success returns `(code_point, utf8_bytes, byte_count)`, where
/// `byte_count` is the number of *unescaped* bytes (each consumed 3 input
/// bytes). Mirrors the C++ `UnescapeUTF8CharacterAtIndex`.
#[inline]
fn unescape_utf8_char_at(text: &[u8], index: usize) -> Option<(u32, [u8; 4], usize)> {
    let mut bytes = [0u8; 4];
    bytes[0] = unescape_byte_at(text, index)?;
    let mut n = 1usize;

    // Lead byte (same test as CBU8_IS_LEAD: 0xC0..=0xFD): collect up to three
    // escaped trail bytes (0x80..=0xBF).
    if bytes[0].wrapping_sub(0xC0) < 0x3E {
        while n < 4 {
            match unescape_byte_at(text, index + n * 3) {
                Some(b) if b & 0xC0 == 0x80 => {
                    bytes[n] = b;
                    n += 1;
                }
                _ => break,
            }
        }
    }

    // Decode the first scalar value. Rust's UTF-8 validation is the same
    // well-formedness check ICU's U8_NEXT applies (no overlongs, surrogates,
    // or values above U+10FFFF). A valid prefix followed by junk still
    // decodes its first character, as in C++.
    let valid = match core::str::from_utf8(&bytes[..n]) {
        Ok(s) => s,
        Err(e) => {
            // The first `valid_up_to` bytes are known to be valid UTF-8.
            core::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?
        }
    };
    let ch = valid.chars().next()?;
    Some((ch as u32, bytes, ch.len_utf8()))
}

/// Unescapes a URL component for display.
///
/// `out` must be at least `text.len()` long (unescaping never grows the
/// string). Returns the number of bytes written.
///
/// `on_unescaped` is called once per unescaped byte, in increasing order, with
/// the offset of its `%XX` sequence in `text`. Each such sequence shrank from 3
/// bytes to 1; this is what `base::OffsetAdjuster` needs.
///
/// `rules` must not be `rule::NONE`; callers handle that case by copying.
pub fn unescape_url_into(
    text: &[u8],
    rules: u32,
    out: &mut [u8],
    mut on_unescaped: impl FnMut(usize),
) -> usize {
    debug_assert!(rules != rule::NONE);
    let mut o = 0usize;
    let mut i = 0usize;
    let len = text.len();

    while i < len {
        // Bytes other than '%' can never start an escape.
        let c = text[i];
        if c != b'%' {
            out[o] = if c == b'+' && rules & rule::REPLACE_PLUS_WITH_SPACE != 0 { b' ' } else { c };
            o += 1;
            i += 1;
            continue;
        }

        match unescape_utf8_char_at(text, i) {
            Some((cp, bytes, n)) => {
                if should_unescape_code_point(rules, cp) {
                    out[o..o + n].copy_from_slice(&bytes[..n]);
                    for j in 0..n {
                        on_unescaped(i + j * 3);
                    }
                    o += n;
                } else {
                    // Valid but unsafe to show: keep it escaped.
                    out[o..o + 3 * n].copy_from_slice(&text[i..i + 3 * n]);
                    o += 3 * n;
                }
                i += 3 * n;
            }
            None => {
                // A `%XX` that is not valid UTF-8 is unescaped as a raw byte
                // (see crbug.com/40570496); anything else is copied as is.
                if let Some(b) = unescape_byte_at(text, i) {
                    out[o] = b;
                    on_unescaped(i);
                    o += 1;
                    i += 3;
                } else {
                    out[o] = b'%';
                    o += 1;
                    i += 1;
                }
            }
        }
    }
    o
}

/// Unescapes everything, for binary use. Only `NORMAL` and
/// `REPLACE_PLUS_WITH_SPACE` are meaningful. `out` must be at least
/// `text.len()` long; returns the number of bytes written.
pub fn unescape_binary_into(text: &[u8], rules: u32, out: &mut [u8]) -> usize {
    let plus = rules & rule::REPLACE_PLUS_WITH_SPACE != 0;
    let mut o = 0usize;
    let mut i = 0usize;
    while i < text.len() {
        if let Some(b) = unescape_byte_at(text, i) {
            out[o] = b;
            i += 3;
        } else {
            let c = text[i];
            out[o] = if plus && c == b'+' { b' ' } else { c };
            i += 1;
        }
        o += 1;
    }
    o
}

/// Returns whether `text` contains any byte of `bytes` in `%XX` form.
pub fn contains_encoded_bytes(text: &[u8], bytes: &[u8]) -> bool {
    // A 256-bit set makes this O(n) regardless of `bytes.len()`.
    let mut set = [0u32; 8];
    for &b in bytes {
        set[(b >> 5) as usize] |= 1 << (b & 31);
    }
    let set = Charmap(set);
    let mut i = 0usize;
    while i < text.len() {
        if let Some(b) = unescape_byte_at(text, i) {
            if set.contains(b) {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unescape(text: &str, rules: u32) -> Vec<u8> {
        let mut out = vec![0u8; text.len()];
        let n = unescape_url_into(text.as_bytes(), rules, &mut out, |_| {});
        out.truncate(n);
        out
    }

    fn html16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn escape_query_param() {
        assert_eq!(escape(b"a b+c&d", &QUERY, true, false), b"a+b%2Bc%26d");
        assert_eq!(escape(b"a b", &QUERY, false, false), b"a%20b");
        assert_eq!(escape(b"-_.!~*'()", &QUERY, false, false), b"-_.!~*'()");
    }

    #[test]
    fn escape_unreserved_and_path() {
        assert_eq!(escape(b"a-._~ /", &UNRESERVED, false, false), b"a-._~%20%2F");
        assert_eq!(escape(b"/a b#?", &PATH, false, false), b"/a%20b%23%3F");
        assert_eq!(escape("\u{e9}".as_bytes(), &NON_ASCII, false, false), b"%C3%A9");
        assert_eq!(escape(b"100%", &NON_ASCII_AND_PERCENT, false, false), b"100%25");
    }

    #[test]
    fn escape_keeps_valid_escapes_for_external_handler() {
        assert_eq!(escape(b"%20%zz", &EXTERNAL_HANDLER, false, true), b"%20%25zz");
        assert_eq!(escape(b"%41", &EXTERNAL_HANDLER, false, true), b"%41");
        assert_eq!(escape(b"a%4", &EXTERNAL_HANDLER, false, true), b"a%254");
    }

    #[test]
    fn escape_len_is_exact_for_all_bytes() {
        let all: Vec<u8> = (0..=255u8).collect();
        for map in [UNRESERVED, QUERY, PATH, NSURL, URL_ENCODED, NON_ASCII_AND_PERCENT, NON_ASCII] {
            for plus in [false, true] {
                for keep in [false, true] {
                    let mut out = vec![0; escaped_len(&all, &map, plus, keep)];
                    assert_eq!(escape_into(&all, &map, plus, keep, &mut out), out.len());
                }
            }
        }
    }

    #[test]
    fn unescape_basic() {
        assert_eq!(unescape("i%20=%203%3b", rule::SPACES), b"i = 3%3b");
        assert_eq!(
            unescape("i%20=%203%3b", rule::URL_SPECIAL_CHARS_EXCEPT_PATH_SEPARATORS | rule::SPACES),
            b"i = 3;"
        );
        assert_eq!(unescape("%2F%5C", rule::NORMAL), b"%2F%5C");
        assert_eq!(unescape("%2F%5C", rule::PATH_SEPARATORS), b"/\\");
        assert_eq!(unescape("a+b", rule::REPLACE_PLUS_WITH_SPACE), b"a b");
        assert_eq!(unescape("%", rule::NORMAL), b"%");
        assert_eq!(unescape("%4", rule::NORMAL), b"%4");
        assert_eq!(unescape("%zz", rule::NORMAL), b"%zz");
        assert_eq!(unescape("%00", rule::NORMAL), b"%00");
    }

    #[test]
    fn unescape_utf8_and_spoofing() {
        assert_eq!(unescape("%C3%A9", rule::NORMAL), "\u{e9}".as_bytes());
        // RLO stays escaped.
        assert_eq!(unescape("%E2%80%AE", rule::NORMAL), b"%E2%80%AE");
        // Lock emoji stays escaped.
        assert_eq!(unescape("%F0%9F%94%92", rule::NORMAL), b"%F0%9F%94%92");
        // Other emoji is fine.
        assert_eq!(unescape("%F0%9F%98%80", rule::NORMAL), "\u{1F600}".as_bytes());
        // Invalid UTF-8 bytes are unescaped individually.
        assert_eq!(unescape("%C3", rule::NORMAL), b"\xC3");
        assert_eq!(unescape("%C3%A9%A9", rule::NORMAL), b"\xC3\xA9\xA9");
        // Surrogates are invalid.
        assert_eq!(unescape("%ED%A0%80", rule::NORMAL), b"\xED\xA0\x80");
    }

    #[test]
    fn unescape_adjustments() {
        let text = b"a%C3%A9b%E2%80%AE%FF";
        let mut out = vec![0u8; text.len()];
        let mut offsets = Vec::new();
        let n = unescape_url_into(text, rule::NORMAL, &mut out, |o| offsets.push(o));
        assert_eq!(&out[..n], b"a\xC3\xA9b%E2%80%AE\xFF");
        assert_eq!(offsets, vec![1, 4, 17]);
    }

    #[test]
    fn unescape_binary() {
        let mut out = vec![0u8; 16];
        let n = unescape_binary_into(b"%00%2F+x", rule::NORMAL, &mut out);
        assert_eq!(&out[..n], b"\0/+x");
        let n = unescape_binary_into(
            b"%00%2F+x",
            rule::NORMAL | rule::REPLACE_PLUS_WITH_SPACE,
            &mut out,
        );
        assert_eq!(&out[..n], b"\0/ x");
    }

    #[test]
    fn contains_encoded() {
        assert!(contains_encoded_bytes(b"a%2Fb", b"/"));
        assert!(!contains_encoded_bytes(b"a/b%25", b"/"));
        assert!(contains_encoded_bytes(b"a/b%25", b"%/"));
        assert!(!contains_encoded_bytes(b"%2", b"\x02"));
    }

    #[test]
    fn html() {
        let s = b"<a href=\"x\">'&'</a>";
        let mut out = vec![0u8; escaped_for_html_len(s)];
        escape_for_html_into(s, &mut out);
        assert_eq!(out, b"&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");

        let s16 = html16("&lt;b&gt; &amp;lt; &unknown; &#39;");
        let mut out16 = vec![0u16; s16.len()];
        let n = unescape_for_html_into(&s16, &mut out16);
        assert_eq!(String::from_utf16(&out16[..n]).unwrap(), "<b> &lt; &unknown; '");
    }
}
