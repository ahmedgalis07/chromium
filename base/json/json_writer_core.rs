// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of the formatting behind `base/json/json_writer.h`:
//! numbers, and the punctuation, line breaks and indentation around
//! dictionaries and lists.
//!
//! `base::Value` trees live in C++, so json_writer.cc walks the tree and calls
//! into these functions (through the bridge in `json_writer_rust.rs`) for each
//! piece of output. Everything here appends to a [`Sink`], allocating nothing.

use super::string_escape_core::{escape_json_utf8, Sink};

#[cfg(windows)]
pub const LINE_ENDING: &[u8] = b"\r\n";
#[cfg(not(windows))]
pub const LINE_ENDING: &[u8] = b"\n";

/// Spaces per indent level when pretty printing.
const INDENT_WIDTH: usize = 3;

fn push_indent(depth: usize, sink: &mut impl Sink) {
    const SPACES: &[u8; 64] = &[b' '; 64];
    let mut n = depth * INDENT_WIDTH;
    while n > 0 {
        let k = n.min(SPACES.len());
        sink.push(&SPACES[..k]);
        n -= k;
    }
}

/// Writes the decimal form of `v`.
pub fn write_i64(v: i64, sink: &mut impl Sink) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    let neg = v < 0;
    let mut n = v.unsigned_abs();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    sink.push(&buf[pos..]);
}

/// A small fixed-capacity byte buffer used to format one number.
struct NumBuf {
    buf: [u8; 40],
    len: usize,
}

impl NumBuf {
    fn new() -> Self {
        NumBuf { buf: [0; 40], len: 0 }
    }
    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Sink for NumBuf {
    fn push(&mut self, bytes: &[u8]) {
        // Callers stay within capacity; see `format_double`.
        let end = self.len + bytes.len();
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }
}

/// The shortest decimal digits that round-trip to the finite, non-negative
/// `v`, with ties broken to even as double-conversion does, and the position
/// of the decimal point relative to the first digit: `v` equals
/// `0.d1d2d3... * 10^decimal_point`. Zero gives ("0", 1).
fn shortest_digits(v: f64, digits: &mut [u8; 20]) -> (usize, i32) {
    let mut buf = ryu::Buffer::new();
    // ryu prints forms such as "1e21", "1.5e-7", "0.00295" and "123.25".
    let s = buf.format_finite(v).as_bytes();
    let (mantissa, exp) = match s.iter().position(|&c| c == b'e') {
        Some(e) => {
            let exp = std::str::from_utf8(&s[e + 1..]).ok().and_then(|t| t.parse().ok());
            (&s[..e], exp.expect("ryu exponent"))
        }
        None => (s, 0i32),
    };
    let mut len = 0;
    let mut int_len: i32 = 0;
    let mut seen_point = false;
    for &c in mantissa {
        if c == b'.' {
            seen_point = true;
            continue;
        }
        if !seen_point {
            int_len += 1;
        }
        if len == 0 && c == b'0' {
            // Leading zeros move the decimal point instead of being digits.
            int_len -= 1;
            continue;
        }
        digits[len] = c;
        len += 1;
    }
    while len > 0 && digits[len - 1] == b'0' {
        len -= 1;
    }
    if len == 0 {
        digits[0] = b'0';
        return (1, 1);
    }
    (len, int_len + exp)
}

/// Formats a finite `v` the way `base::NumberToString(double)` does: the
/// shortest digits that round-trip, in plain decimal notation when the
/// decimal exponent is in [-6, 12) and in `d.ddde+N` notation otherwise
/// (double-conversion's `ToShortest` with `EMIT_POSITIVE_EXPONENT_SIGN`).
fn format_double(v: f64, out: &mut NumBuf) {
    let mut digit_buf = [0u8; 20];
    let (n, decimal_point) = shortest_digits(v.abs(), &mut digit_buf);
    let digits = &digit_buf[..n];
    let exponent = decimal_point - 1;

    if v.is_sign_negative() {
        out.push(b"-");
    }
    let len = digits.len() as i32;
    if (-6..12).contains(&exponent) {
        if decimal_point <= 0 {
            out.push(b"0.");
            for _ in 0..-decimal_point {
                out.push(b"0");
            }
            out.push(digits);
        } else if decimal_point >= len {
            out.push(digits);
            for _ in 0..decimal_point - len {
                out.push(b"0");
            }
        } else {
            let dp = decimal_point as usize;
            out.push(&digits[..dp]);
            out.push(b".");
            out.push(&digits[dp..]);
        }
    } else {
        out.push(&digits[..1]);
        if digits.len() > 1 {
            out.push(b".");
            out.push(&digits[1..]);
        }
        out.push(if exponent < 0 { b"e-" } else { b"e+" });
        write_i64(exponent.unsigned_abs() as i64, out);
    }
}

/// Writes a JSON number for `v`, as `JSONWriter` does.
///
/// With `omit_type_preservation`, a value with no fractional part that fits
/// in an `int64_t` is written as an integer. Otherwise the output always
/// contains a `.`, `e` or `E` so that it reads back as a double. Infinities
/// and NaN, which JSON can't represent, come out as `0.0`, as before.
pub fn write_double(v: f64, omit_type_preservation: bool, sink: &mut impl Sink) {
    // [-2^63, 2^63) is exactly the range of doubles that convert to int64_t
    // without overflow. NaN fails both comparisons.
    if omit_type_preservation
        && (-9223372036854775808.0..9223372036854775808.0).contains(&v)
        && v.floor() == v
    {
        write_i64(v as i64, sink);
        return;
    }
    if !v.is_finite() {
        // NumberToString() returns "" for these; the writer then appended
        // ".0" and prefixed "0".
        sink.push(b"0.0");
        return;
    }
    let mut out = NumBuf::new();
    format_double(v, &mut out);
    let s = out.bytes();
    sink.push(s);
    // Plain decimal output of a non-integer always has a leading digit
    // ("0.5", never ".5"), so only the ".0" suffix is ever needed.
    if !s.iter().any(|&c| c == b'.' || c == b'e' || c == b'E') {
        sink.push(b".0");
    }
}

/// Opens a dictionary.
pub fn begin_dict(pretty: bool, sink: &mut impl Sink) {
    sink.push(b"{");
    if pretty {
        sink.push(LINE_ENDING);
    }
}

/// Writes everything that precedes a dictionary value: the separator from the
/// previous entry (unless `first`), indentation, the escaped key, and `:`.
/// `indent_depth` is the depth of the dictionary itself.
pub fn dict_key(key: &[u8], first: bool, pretty: bool, indent_depth: usize, sink: &mut impl Sink) {
    if !first {
        sink.push(b",");
        if pretty {
            sink.push(LINE_ENDING);
        }
    }
    if pretty {
        push_indent(indent_depth + 1, sink);
    }
    escape_json_utf8(key, true, sink);
    sink.push(if pretty { b": " } else { b":" });
}

/// Closes a dictionary. `any_entries` says whether `dict_key` was called.
pub fn end_dict(any_entries: bool, pretty: bool, indent_depth: usize, sink: &mut impl Sink) {
    if pretty {
        if any_entries {
            sink.push(LINE_ENDING);
        }
        push_indent(indent_depth, sink);
    }
    sink.push(b"}");
}

/// Opens a list.
pub fn begin_list(pretty: bool, sink: &mut impl Sink) {
    sink.push(if pretty { b"[ " } else { b"[" });
}

/// Separates two list elements.
pub fn list_separator(pretty: bool, sink: &mut impl Sink) {
    sink.push(if pretty { b", " } else { b"," });
}

/// Closes a list.
pub fn end_list(pretty: bool, sink: &mut impl Sink) {
    sink.push(if pretty { b" ]" } else { b"]" });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dbl(v: f64, omit: bool) -> String {
        let mut s = Vec::new();
        write_double(v, omit, &mut s);
        String::from_utf8(s).unwrap()
    }

    #[test]
    fn doubles() {
        // These mirror json_writer_unittest.cc and NumberToString's tests.
        assert_eq!(dbl(1.0, false), "1.0");
        assert_eq!(dbl(-0.8, false), "-0.8");
        assert_eq!(dbl(0.5, false), "0.5");
        assert_eq!(dbl(1e-7, false), "1e-7");
        assert_eq!(dbl(1.5e-7, false), "1.5e-7");
        assert_eq!(dbl(1e-6, false), "0.000001");
        assert_eq!(dbl(123456789012.0, false), "123456789012.0");
        assert_eq!(dbl(1234567890123.0, false), "1.234567890123e+12");
        assert_eq!(dbl(1e12, false), "1e+12");
        assert_eq!(dbl(1e21, false), "1e+21");
        assert_eq!(dbl(0.0, false), "0.0");
        assert_eq!(dbl(-0.0, false), "-0.0");
        assert_eq!(dbl(f64::INFINITY, false), "0.0");
        assert_eq!(dbl(f64::NEG_INFINITY, false), "0.0");
        assert_eq!(dbl(f64::NAN, false), "0.0");
        assert_eq!(dbl(5e-324, false), "5e-324");
        assert_eq!(dbl(f64::MAX, false), "1.7976931348623157e+308");
        // Ties between two shortest candidates go to the even digit.
        assert_eq!(dbl(0.0029535293579101562, false), "0.0029535293579101562");
        assert_eq!(dbl(887816449745198.25, false), "8.878164497451982e+14");
        assert_eq!(dbl(123.25, false), "123.25");
        assert_eq!(dbl(100.0, false), "100.0");
    }

    #[test]
    fn doubles_without_type_preservation() {
        assert_eq!(dbl(2.0, true), "2");
        assert_eq!(dbl(-0.0, true), "0");
        assert_eq!(dbl(1e12, true), "1000000000000");
        assert_eq!(dbl(2.5, true), "2.5");
        assert_eq!(dbl(-9223372036854775808.0, true), "-9223372036854775808");
        assert_eq!(dbl(9223372036854775808.0, true), "9.223372036854776e+18");
        assert_eq!(dbl(f64::NAN, true), "0.0");
    }

    #[test]
    fn ints() {
        for v in [0i64, 1, -1, 42, i32::MAX as i64, i32::MIN as i64, i64::MIN, i64::MAX] {
            let mut s = Vec::new();
            write_i64(v, &mut s);
            assert_eq!(String::from_utf8(s).unwrap(), v.to_string());
        }
    }

    /// A minimal value tree, walked the same way json_writer.cc walks
    /// `base::Value`, to test the layout functions together.
    enum V {
        Int(i64),
        Str(&'static str),
        List(Vec<V>),
        Dict(Vec<(&'static str, V)>),
    }

    fn write(v: &V, pretty: bool, depth: usize, s: &mut Vec<u8>) {
        match v {
            V::Int(i) => write_i64(*i, s),
            V::Str(t) => {
                escape_json_utf8(t.as_bytes(), true, s);
            }
            V::List(items) => {
                begin_list(pretty, s);
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        list_separator(pretty, s);
                    }
                    write(item, pretty, depth, s);
                }
                end_list(pretty, s);
            }
            V::Dict(entries) => {
                begin_dict(pretty, s);
                for (i, (k, item)) in entries.iter().enumerate() {
                    dict_key(k.as_bytes(), i == 0, pretty, depth, s);
                    write(item, pretty, depth + 1, s);
                }
                end_dict(!entries.is_empty(), pretty, depth, s);
            }
        }
    }

    fn sample() -> V {
        V::Dict(vec![
            ("list", V::List(vec![V::Int(1), V::Int(2)])),
            ("dict", V::Dict(vec![("inner", V::Str("a<b"))])),
            ("empty", V::Dict(vec![])),
        ])
    }

    #[test]
    fn layout_compact() {
        let mut s = Vec::new();
        write(&sample(), false, 0, &mut s);
        assert_eq!(
            String::from_utf8(s).unwrap(),
            r#"{"list":[1,2],"dict":{"inner":"a\u003Cb"},"empty":{}}"#
        );
    }

    #[test]
    fn layout_pretty() {
        let mut s = Vec::new();
        write(&sample(), true, 0, &mut s);
        let nl = std::str::from_utf8(LINE_ENDING).unwrap();
        let expected = [
            "{",
            "   \"list\": [ 1, 2 ],",
            "   \"dict\": {",
            "      \"inner\": \"a\\u003Cb\"",
            "   },",
            "   \"empty\": {",
            "   }",
            "}",
        ]
        .join(nl);
        assert_eq!(String::from_utf8(s).unwrap(), expected);
    }

    #[test]
    fn deep_indent() {
        let mut s = Vec::new();
        push_indent(30, &mut s);
        assert_eq!(s.len(), 90);
        assert!(s.iter().all(|&c| c == b' '));
    }
}
