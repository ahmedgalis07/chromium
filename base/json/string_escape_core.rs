// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of the JSON string escaping behind
//! `base/json/string_escape.h`.
//!
//! This module has no FFI dependencies so that it can be unit tested on its
//! own. The `cxx` bridge in `json_writer_rust.rs` exposes it to C++.
//!
//! Output goes to a [`Sink`]. Runs of characters that need no escaping are
//! handed to the sink as one slice, so typical strings (which need little or
//! no escaping) cost one bounds-checked scan and one copy. The previous C++
//! implementation decoded and re-encoded every code point, and formatted each
//! `\uXXXX` escape through `vsnprintf`.

/// Somewhere to append output bytes.
pub trait Sink {
    fn push(&mut self, bytes: &[u8]);
}

impl Sink for Vec<u8> {
    #[inline]
    fn push(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// UTF-8 encoding of U+FFFD REPLACEMENT CHARACTER, written in place of each
/// invalid code unit sequence.
const REPLACEMENT: &[u8] = "\u{FFFD}".as_bytes();

/// What to do with an ASCII byte in a UTF-8 string.
/// 0: copy as is. 1: two-character escape (see `short_escape`). 2: `\u00XX`.
const ASCII_CLASS: [u8; 128] = {
    let mut t = [0u8; 128];
    let mut c = 0;
    while c < 0x20 {
        t[c] = 2;
        c += 1;
    }
    t[b'\x08' as usize] = 1;
    t[b'\x0C' as usize] = 1;
    t[b'\n' as usize] = 1;
    t[b'\r' as usize] = 1;
    t[b'\t' as usize] = 1;
    t[b'\\' as usize] = 1;
    t[b'"' as usize] = 1;
    // `<` is escaped to prevent script execution when JSON is embedded in
    // HTML. `>` is not, which saves a few bytes.
    t[b'<' as usize] = 1;
    t
};

/// The escape for a character that has a dedicated short form. `<` maps to
/// `\u003C`, matching the previous implementation.
#[inline]
fn short_escape(c: u8) -> &'static [u8] {
    match c {
        b'\x08' => b"\\b",
        b'\x0C' => b"\\f",
        b'\n' => b"\\n",
        b'\r' => b"\\r",
        b'\t' => b"\\t",
        b'\\' => b"\\\\",
        b'"' => b"\\\"",
        b'<' => b"\\u003C",
        _ => unreachable!(),
    }
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Writes `\u00XX` for the byte `c`, with upper-case hex digits.
#[inline]
fn push_u00(c: u8, sink: &mut impl Sink) {
    sink.push(&[
        b'\\',
        b'u',
        b'0',
        b'0',
        HEX_UPPER[(c >> 4) as usize],
        HEX_UPPER[(c & 0xF) as usize],
    ]);
}

/// Escapes one ASCII byte whose `ASCII_CLASS` is non-zero.
#[inline]
fn push_ascii_escape(c: u8, sink: &mut impl Sink) {
    if ASCII_CLASS[c as usize] == 1 {
        sink.push(short_escape(c));
    } else {
        push_u00(c, sink);
    }
}

/// Escapes a run of valid UTF-8. Characters copied through unchanged are
/// handed to `sink` in as few slices as possible.
fn escape_valid_utf8(s: &[u8], sink: &mut impl Sink) {
    let mut run_start = 0;
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            if ASCII_CLASS[b as usize] != 0 {
                sink.push(&s[run_start..i]);
                push_ascii_escape(b, sink);
                run_start = i + 1;
            }
            i += 1;
        } else if b == 0xE2 && s[i + 1] == 0x80 && (s[i + 2] | 1) == 0xA9 {
            // `s` is valid UTF-8, so a 0xE2 lead byte has both trail bytes.
            // U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR are line
            // terminators in JavaScript, so they are escaped.
            sink.push(&s[run_start..i]);
            sink.push(if s[i + 2] == 0xA8 { b"\\u2028" } else { b"\\u2029" });
            i += 3;
            run_start = i;
        } else {
            // Skip the rest of this (valid) multi-byte sequence.
            i += if b >= 0xF0 {
                4
            } else if b >= 0xE0 {
                3
            } else {
                2
            };
        }
    }
    sink.push(&s[run_start..]);
}

/// Appends a JSON-escaped version of the UTF-8 string `s` to `sink`, in
/// double quotes if `put_in_quotes`. Each maximal ill-formed subsequence
/// becomes one U+FFFD, as `CBU8_NEXT` does. Returns false if any replacement
/// was made.
pub fn escape_json_utf8(s: &[u8], put_in_quotes: bool, sink: &mut impl Sink) -> bool {
    if put_in_quotes {
        sink.push(b"\"");
    }
    let mut ok = true;
    for chunk in s.utf8_chunks() {
        escape_valid_utf8(chunk.valid().as_bytes(), sink);
        if !chunk.invalid().is_empty() {
            sink.push(REPLACEMENT);
            ok = false;
        }
    }
    if put_in_quotes {
        sink.push(b"\"");
    }
    ok
}

/// As [`escape_json_utf8`], for UTF-16 input. Each unpaired surrogate becomes
/// one U+FFFD. The output is UTF-8.
pub fn escape_json_utf16(s: &[u16], put_in_quotes: bool, sink: &mut impl Sink) -> bool {
    if put_in_quotes {
        sink.push(b"\"");
    }
    let mut ok = true;
    // UTF-8 output is staged here so the sink sees few, larger slices.
    let mut buf = [0u8; 256];
    let mut len = 0;
    let mut i = 0;
    while i < s.len() {
        // Worst case for one code unit (or pair) is 6 bytes (`\u2028`).
        if len + 6 > buf.len() {
            sink.push(&buf[..len]);
            len = 0;
        }
        let u = s[i];
        i += 1;
        if u < 0x80 {
            let b = u as u8;
            if ASCII_CLASS[b as usize] == 0 {
                buf[len] = b;
                len += 1;
            } else {
                let e: &[u8] = if ASCII_CLASS[b as usize] == 1 {
                    short_escape(b)
                } else {
                    &[
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX_UPPER[(b >> 4) as usize],
                        HEX_UPPER[(b & 0xF) as usize],
                    ]
                };
                buf[len..len + e.len()].copy_from_slice(e);
                len += e.len();
            }
            continue;
        }
        let cp = if (0xD800..0xDC00).contains(&u) && i < s.len() && (0xDC00..0xE000).contains(&s[i])
        {
            let lo = s[i];
            i += 1;
            0x10000 + (((u as u32) - 0xD800) << 10) + ((lo as u32) - 0xDC00)
        } else if (0xD800..0xE000).contains(&u) {
            ok = false;
            0xFFFD
        } else {
            u as u32
        };
        if cp == 0x2028 || cp == 0x2029 {
            let e: &[u8] = if cp == 0x2028 { b"\\u2028" } else { b"\\u2029" };
            buf[len..len + 6].copy_from_slice(e);
            len += 6;
        } else {
            let c = char::from_u32(cp).unwrap_or('\u{FFFD}');
            len += c.encode_utf8(&mut buf[len..]).len();
        }
    }
    sink.push(&buf[..len]);
    if put_in_quotes {
        sink.push(b"\"");
    }
    ok
}

/// Escapes the bytes of `s` without treating them as UTF-8: printable ASCII
/// is copied, the special characters get their short escapes, and every other
/// byte becomes `\u00XX`. The result looks like JSON but is not valid JSON
/// for non-ASCII input.
pub fn escape_bytes_as_invalid_json(s: &[u8], put_in_quotes: bool, sink: &mut impl Sink) {
    if put_in_quotes {
        sink.push(b"\"");
    }
    let mut run_start = 0;
    for (i, &b) in s.iter().enumerate() {
        if b < 0x80 && ASCII_CLASS[b as usize] == 0 && b != 0x7F {
            continue;
        }
        sink.push(&s[run_start..i]);
        if b < 0x80 && ASCII_CLASS[b as usize] == 1 {
            sink.push(short_escape(b));
        } else {
            push_u00(b, sink);
        }
        run_start = i + 1;
    }
    sink.push(&s[run_start..]);
    if put_in_quotes {
        sink.push(b"\"");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &[u8], q: bool) -> (String, bool) {
        let mut v = Vec::new();
        let ok = escape_json_utf8(s, q, &mut v);
        (String::from_utf8(v).unwrap(), ok)
    }

    fn esc16(s: &str) -> (String, bool) {
        let u: Vec<u16> = s.encode_utf16().collect();
        esc16_units(&u)
    }

    fn esc16_units(u: &[u16]) -> (String, bool) {
        let mut v = Vec::new();
        let ok = escape_json_utf16(u, true, &mut v);
        (String::from_utf8(v).unwrap(), ok)
    }

    fn bytes(s: &[u8], q: bool) -> String {
        let mut v = Vec::new();
        escape_bytes_as_invalid_json(s, q, &mut v);
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn basic_cases() {
        // These mirror string_escape_unittest.cc.
        let cases: &[(&str, &str)] = &[
            ("\u{2028}\u{2029}", "\\u2028\\u2029"),
            ("a\x08\x0C\n\r\t\x0B\x01\\.\"z", "a\\b\\f\\n\\r\\t\\u000B\\u0001\\\\.\\\"z"),
            ("b\x0F\x7F\u{1234}<", "b\\u000F\x7F\u{1234}\\u003C"),
            ("c<>d", "c\\u003C>d"),
            ("Hello\u{2028}World", "Hello\\u2028World"),
            ("\u{1F600}", "\u{1F600}"),
        ];
        for (input, expected) in cases {
            assert_eq!(esc(input.as_bytes(), false), (expected.to_string(), true), "{input:?}");
            assert_eq!(esc16(input), (format!("\"{expected}\""), true), "{input:?}");
        }
        assert_eq!(esc(b"", true).0, "\"\"");
        assert_eq!(esc(b"\x00", false).0, "\\u0000");
    }

    #[test]
    fn invalid_utf8_is_replaced() {
        assert_eq!(esc(b"a\xFFb", false), ("a\u{FFFD}b".into(), false));
        // A truncated sequence at the end is one replacement.
        assert_eq!(esc(b"\xE2\x82", false), ("\u{FFFD}".into(), false));
        // Encoded surrogates are ill-formed: one replacement per byte.
        assert_eq!(esc(b"\xED\xA0\x80", false), ("\u{FFFD}\u{FFFD}\u{FFFD}".into(), false));
        // A truncated U+2028 must not be mistaken for the escape.
        assert_eq!(esc(b"\xE2\x80", false), ("\u{FFFD}".into(), false));
        assert_eq!(esc(b"\xF4\x90\x80\x80", false).1, false);
    }

    #[test]
    fn invalid_utf16_is_replaced() {
        assert_eq!(esc16_units(&[0x61, 0xD800, 0x62]), ("\"a\u{FFFD}b\"".into(), false));
        assert_eq!(esc16_units(&[0xDC00, 0xD800]), ("\"\u{FFFD}\u{FFFD}\"".into(), false));
        assert_eq!(esc16_units(&[0xD83D, 0xDE00]), ("\"\u{1F600}\"".into(), true));
    }

    #[test]
    fn long_utf16_crosses_staging_buffer() {
        let s: String = std::iter::repeat("<\u{2028}é\u{1F600}x").take(200).collect();
        let (out, ok) = esc16(&s);
        assert!(ok);
        assert_eq!(out, format!("\"{}\"", esc(s.as_bytes(), false).0));
    }

    #[test]
    fn bytes_as_invalid_json() {
        assert_eq!(
            bytes(b"\x00\x01\x7F\x80\xFFa\"<", true),
            "\"\\u0000\\u0001\\u007F\\u0080\\u00FFa\\\"\\u003C\""
        );
        assert_eq!(bytes(b"\n\t", false), "\\n\\t");
        assert_eq!(bytes(b"", false), "");
    }
}
