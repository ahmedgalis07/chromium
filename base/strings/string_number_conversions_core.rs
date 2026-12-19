// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of `base/strings/string_number_conversions.h`.
//!
//! This module has no FFI dependencies so that it can be unit tested on its
//! own. The `cxx` bridge in `string_number_conversions_rust.rs` exposes it to
//! C++.
//!
//! Behavior matches the previous C++ implementation exactly, including its
//! quirks (for example, which leading whitespace `StringToDouble()` skips
//! before deciding the input is invalid). The double formatting and parsing
//! that used to go through the `double_conversion` library now uses Ryu and
//! Rust's standard library, which are also shortest-round-trip and correctly
//! rounded; this file reproduces `double_conversion`'s output layout and
//! grammar.
//!
//! Shortest double formatting uses the Ryu crate, which base already links
//! (through serde_json_lenient). Nothing here allocates on the heap except
//! `string_to_double()` for UTF-16 inputs longer than 128 code units.

use core::fmt::Write;

// ---------------------------------------------------------------------------
// Integer -> string
// ---------------------------------------------------------------------------

/// Longest output of `format_u64()`/`format_i64()`: 20 digits plus a sign.
pub const MAX_INT_LEN: usize = 21;

/// Longest output of `format_u128()`: 39 digits.
pub const MAX_U128_LEN: usize = 39;

static DIGIT_PAIRS: &[u8; 200] = b"\
    0001020304050607080910111213141516171819\
    2021222324252627282930313233343536373839\
    4041424344454647484950515253545556575859\
    6061626364656667686970717273747576777879\
    8081828384858687888990919293949596979899";

/// Writes the decimal digits of `n` to the end of `buf` and returns the index
/// of the first digit. Emits two digits per division.
#[inline]
fn write_digits_back(mut n: u64, buf: &mut [u8]) -> usize {
    let mut pos = buf.len();
    while n >= 100 {
        let pair = (n % 100) as usize * 2;
        n /= 100;
        pos -= 2;
        buf[pos..pos + 2].copy_from_slice(&DIGIT_PAIRS[pair..pair + 2]);
    }
    if n >= 10 {
        let pair = n as usize * 2;
        pos -= 2;
        buf[pos..pos + 2].copy_from_slice(&DIGIT_PAIRS[pair..pair + 2]);
    } else {
        pos -= 1;
        buf[pos] = b'0' + n as u8;
    }
    pos
}

/// Writes `value` in decimal to the end of `out`, which must be at least
/// `MAX_INT_LEN` bytes long. Returns the index of the first byte written: the
/// result is `out[start..]`.
pub fn format_u64(value: u64, out: &mut [u8]) -> usize {
    write_digits_back(value, out)
}

/// As `format_u64()`, with a leading '-' for negative values.
pub fn format_i64(value: i64, out: &mut [u8]) -> usize {
    let mut start = write_digits_back(value.unsigned_abs(), out);
    if value < 0 {
        start -= 1;
        out[start] = b'-';
    }
    start
}

// ---------------------------------------------------------------------------
// String -> integer
// ---------------------------------------------------------------------------

/// A code unit of a narrow (UTF-8) or wide (UTF-16) string.
pub trait CodeUnit: Copy {
    fn get(self) -> u32;
}
impl CodeUnit for u8 {
    #[inline(always)]
    fn get(self) -> u32 {
        self as u32
    }
}
impl CodeUnit for u16 {
    #[inline(always)]
    fn get(self) -> u32 {
        self as u32
    }
}

#[inline(always)]
fn is_ascii_whitespace(c: u32) -> bool {
    // base::IsAsciiWhitespace(): kWhitespaceASCII.
    matches!(c, 0x09 | 0x0A | 0x0B | 0x0C | 0x0D | 0x20)
}

/// `base::IsUnicodeWhitespace()`: kWhitespaceUTF16.
fn is_unicode_whitespace(c: u32) -> bool {
    matches!(
        c,
        0x09..=0x0D
            | 0x20
            | 0x85
            | 0xA0
            | 0x1680
            | 0x2000..=0x200A
            | 0x2028
            | 0x2029
            | 0x202F
            | 0x205F
            | 0x3000
    )
}

#[inline(always)]
fn digit_value(c: u32, radix: u32) -> Option<u32> {
    // Equivalent to the old CharToDigit<BASE>() for BASE 10 and 16.
    let d = match c {
        0x30..=0x39 => c - 0x30,
        0x61..=0x7A => c - 0x61 + 10,
        0x41..=0x5A => c - 0x41 + 10,
        _ => return None,
    };
    if d < radix {
        Some(d)
    } else {
        None
    }
}

/// An integer type that strings can be parsed into.
pub trait ParseInt: Copy {
    const SIGNED: bool;
    const ZERO: Self;
    const MIN: Self;
    const MAX: Self;
    /// `self * radix + digit`, or `None` on overflow.
    fn push_digit(self, radix: u32, digit: u32) -> Option<Self>;
    /// `self * radix - digit`, or `None` on underflow.
    fn push_neg_digit(self, radix: u32, digit: u32) -> Option<Self>;
}

macro_rules! impl_parse_int {
    ($($t:ty: $signed:expr),*) => {$(
        impl ParseInt for $t {
            const SIGNED: bool = $signed;
            const ZERO: Self = 0;
            const MIN: Self = <$t>::MIN;
            const MAX: Self = <$t>::MAX;
            #[inline(always)]
            fn push_digit(self, radix: u32, digit: u32) -> Option<Self> {
                self.checked_mul(radix as $t)?.checked_add(digit as $t)
            }
            #[inline(always)]
            fn push_neg_digit(self, radix: u32, digit: u32) -> Option<Self> {
                self.checked_mul(radix as $t)?.checked_sub(digit as $t)
            }
        }
    )*};
}
impl_parse_int!(i32: true, u32: false, i64: true, u64: false, u128: false);

/// Parses the digits in `s` after any sign. On an invalid character, returns
/// the value parsed so far; on overflow, returns the saturated value. Both
/// are reported as invalid.
#[inline]
fn parse_digits<T: ParseInt, C: CodeUnit>(mut s: &[C], radix: u32, negative: bool) -> (T, bool) {
    if s.is_empty() {
        return (T::ZERO, false);
    }
    if radix == 16
        && s.len() > 2
        && s[0].get() == u32::from(b'0')
        && (s[1].get() | 0x20) == u32::from(b'x')
    {
        s = &s[2..];
    }
    let mut value = T::ZERO;
    for &c in s {
        let Some(d) = digit_value(c.get(), radix) else {
            return (value, false);
        };
        let next =
            if negative { value.push_neg_digit(radix, d) } else { value.push_digit(radix, d) };
        match next {
            Some(v) => value = v,
            None => return (if negative { T::MIN } else { T::MAX }, false),
        }
    }
    (value, true)
}

/// `base::StringToInt()` and friends (`radix` 10) and `base::HexStringToInt()`
/// and friends (`radix` 16). Returns the best-effort value and whether the
/// whole input was a valid in-range number.
///
/// Accepted: an optional '+' (or '-' for signed types), then digits; for
/// radix 16 an optional "0x"/"0X" after the sign. Leading ASCII whitespace is
/// skipped for the value but makes the result invalid.
pub fn parse_int<T: ParseInt, C: CodeUnit>(input: &[C], radix: u32) -> (T, bool) {
    let start = input.iter().position(|c| !is_ascii_whitespace(c.get())).unwrap_or(input.len());
    let leading_whitespace = start != 0;
    let mut s = &input[start..];
    let (value, valid) = match s.first().map(|c| c.get()) {
        Some(0x2D) => {
            if !T::SIGNED {
                return (T::ZERO, false);
            }
            parse_digits(&s[1..], radix, true)
        }
        Some(c) => {
            if c == 0x2B {
                s = &s[1..];
            }
            parse_digits(s, radix, false)
        }
        None => parse_digits(s, radix, false),
    };
    (value, valid && !leading_whitespace)
}

// ---------------------------------------------------------------------------
// Double -> string
// ---------------------------------------------------------------------------

/// Longest output of `format_double_shortest()`, e.g.
/// "-1.2345678901234567e-308" or "-0.0000012345678901234567".
pub const MAX_SHORTEST_LEN: usize = 32;

/// Longest output of `format_double_fixed()`: a sign, 60 integer digits, a
/// point and 100 fractional digits.
pub const MAX_FIXED_LEN: usize = 1 + MAX_FIXED_INTEGER_DIGITS + 1 + MAX_FIXED_FRACTION_DIGITS;
const MAX_FIXED_INTEGER_DIGITS: usize = 60;
const MAX_FIXED_FRACTION_DIGITS: usize = 100;

/// A `fmt::Write` sink over a fixed stack buffer.
struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    fn new() -> Self {
        Self { buf: [0; N], len: 0 }
    }
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        if end > N {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Appends bytes to an output slice.
struct Out<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl Out<'_> {
    #[inline]
    fn push(&mut self, c: u8) {
        self.out[self.len] = c;
        self.len += 1;
    }
    #[inline]
    fn extend(&mut self, s: &[u8]) {
        self.out[self.len..self.len + s.len()].copy_from_slice(s);
        self.len += s.len();
    }
    #[inline]
    fn pad(&mut self, c: u8, n: usize) {
        self.out[self.len..self.len + n].fill(c);
        self.len += n;
    }
}

/// Writes `value` in the shortest form that round-trips. Returns the number
/// of bytes written; `out` must be at least `MAX_SHORTEST_LEN` long.
///
/// Matches `double_conversion::DoubleToStringConverter` as base configured
/// it: plain decimal notation for decimal exponents in [-6, 12), otherwise
/// "d.ddde+x"/"d.ddde-x"; "-0" for negative zero; and an empty string for
/// infinities and NaN.
pub fn format_double_shortest(value: f64, out: &mut [u8]) -> usize {
    if !value.is_finite() {
        return 0;
    }
    let (digits, n, exponent) = shortest_digits(value.abs());
    let digits = &digits[..n];

    let mut o = Out { out, len: 0 };
    if value.is_sign_negative() {
        o.push(b'-');
    }
    if (-6..12).contains(&exponent) {
        let point = exponent + 1; // Digits before the decimal point.
        let frac = (n as i32 - point).max(0) as usize;
        decimal_representation(&mut o, digits, point, frac);
    } else {
        o.push(digits[0]);
        if n > 1 {
            o.push(b'.');
            o.extend(&digits[1..]);
        }
        o.push(b'e');
        o.push(if exponent < 0 { b'-' } else { b'+' });
        let mut buf = [0u8; MAX_INT_LEN];
        let start = write_digits_back(u64::from(exponent.unsigned_abs()), &mut buf);
        o.extend(&buf[start..]);
    }
    o.len
}

/// Returns the shortest round-trip decimal digits of a finite, non-negative
/// `abs` (no leading or trailing zeros; "0" for zero), their count, and the
/// decimal exponent of the first digit.
///
/// Uses Ryu, which base already links for JSON. Like double_conversion, it
/// picks the closest candidate and breaks exact ties toward an even last
/// digit. Ryu's text is either "ddd.ddd" or "d.ddde[-]x"; this only
/// re-reads its digits.
fn shortest_digits(abs: f64) -> ([u8; 20], usize, i32) {
    let mut ryu = ryu::Buffer::new();
    let text = ryu.format_finite(abs).as_bytes();
    let mut digits = [0u8; 20];
    let mut n = 0;
    let mut point = None;
    let mut exponent = 0;
    for (i, &c) in text.iter().enumerate() {
        match c {
            b'.' => point = Some(n as i32),
            b'e' => {
                exponent = parse_small_int(&text[i + 1..]);
                break;
            }
            // Skip leading zeros, but count them as digits before the point.
            b'0' if n == 0 => {
                if point.is_some() {
                    exponent -= 1;
                }
            }
            _ => {
                digits[n] = c;
                n += 1;
            }
        }
    }
    // Digits (after the skipped zeros) before the decimal point.
    let before_point = point.unwrap_or(n as i32);
    while n > 0 && digits[n - 1] == b'0' {
        n -= 1;
    }
    if n == 0 {
        digits[0] = b'0';
        return (digits, 1, 0);
    }
    (digits, n, exponent + before_point - 1)
}

/// Writes `value` with exactly `digits` digits after the decimal point,
/// rounding exact halves away from zero. Returns the number of bytes
/// written; `out` must be at least `MAX_FIXED_LEN` long.
///
/// Like `double_conversion`, writes nothing for infinities, NaN, values with
/// magnitude of 1e60 or more, or more than 100 digits. A negative `digits` is
/// treated as 0 (double_conversion's output was malformed there).
pub fn format_double_fixed(value: f64, digits: i32, out: &mut [u8]) -> usize {
    if !value.is_finite() || digits > MAX_FIXED_FRACTION_DIGITS as i32 || value.abs() >= 1e60 {
        return 0;
    }
    let digits = digits.max(0) as usize;
    let abs = value.abs();
    let mut o = Out { out, len: 0 };
    if value.is_sign_negative() {
        o.push(b'-');
    }
    if let Some(scaled) = scaled_fixed(abs, digits) {
        // Fast path: `scaled` is `abs * 10^digits` rounded, so print it with a
        // decimal point inserted `digits` places from the right.
        let mut buf = [0u8; MAX_U128_LEN + 1];
        let start = format_u128_back(scaled, &mut buf);
        let len = buf.len() - start;
        if len <= digits {
            o.push(b'0');
            o.push(b'.');
            o.pad(b'0', digits - len);
            o.extend(&buf[start..]);
        } else {
            let point = buf.len() - digits;
            o.extend(&buf[start..point]);
            if digits > 0 {
                o.push(b'.');
                o.extend(&buf[point..]);
            }
        }
        return o.len;
    }
    let mut buf = StackBuf::<{ MAX_FIXED_LEN + 2 }>::new();
    if is_exact_half(abs, digits) {
        // Rust rounds exact halves to even; double_conversion rounds them up.
        // One more digit is exact (it is the 5), so drop it and round up.
        write!(buf, "{:.*}", digits + 1, abs).expect("buffer is large enough");
        let len = buf.len - 1;
        let s = &mut buf.buf[..len];
        let s = if s.last() == Some(&b'.') { &mut s[..len - 1] } else { s };
        let carry = increment_decimal(s);
        if carry {
            o.push(b'1');
        }
        o.extend(s);
    } else {
        write!(buf, "{:.*}", digits, abs).expect("buffer is large enough");
        o.extend(buf.as_bytes());
    }
    o.len
}

/// `abs * 10^digits`, rounded to the nearest integer with halves rounded up,
/// when that can be computed exactly in 128-bit integer arithmetic. This
/// covers the common cases (few digits, moderate magnitudes) without the
/// general-purpose formatter.
///
/// With `abs = m * 2^e`, `abs * 10^digits = (m * 5^digits) * 2^(e + digits)`.
fn scaled_fixed(abs: f64, digits: usize) -> Option<u128> {
    if abs == 0.0 {
        return Some(0);
    }
    // 5^27 < 2^63 and m < 2^53, so the product fits in a u128.
    if digits > 27 {
        return None;
    }
    let (m, e) = odd_mantissa(abs);
    let n = u128::from(m) * 5u128.pow(digits as u32);
    let shift = e + digits as i32;
    if shift >= 0 {
        if shift as u32 >= n.leading_zeros() {
            return None;
        }
        return Some(n << shift);
    }
    let shift = (-shift) as u32;
    if shift >= 128 {
        // n < 2^116, so abs * 10^digits < 1/2^11: rounds to zero.
        return Some(0);
    }
    let q = n >> shift;
    let rem = n & ((1u128 << shift) - 1);
    let half = 1u128 << (shift - 1);
    Some(if rem >= half { q + 1 } else { q })
}

/// Writes the decimal digits of `n` to the end of `buf` (at least 39 bytes)
/// and returns the index of the first digit.
fn format_u128_back(n: u128, buf: &mut [u8]) -> usize {
    const TEN19: u128 = 10_000_000_000_000_000_000;
    if let Ok(small) = u64::try_from(n) {
        return write_digits_back(small, buf);
    }
    // Emit the low 19 digits, zero-padded, then the rest.
    let end = buf.len();
    let low = (n % TEN19) as u64;
    let start = write_digits_back(low, buf);
    buf[end - 19..start].fill(b'0');
    format_u128_back(n / TEN19, &mut buf[..end - 19])
}

/// Whether `abs * 10^digits` has a fractional part of exactly one half.
///
/// With `abs = m * 2^e` and `m` odd, `abs * 10^digits = m * 5^digits *
/// 2^(e + digits)`, whose fractional part is exactly 1/2 iff `e + digits ==
/// -1`.
fn is_exact_half(abs: f64, digits: usize) -> bool {
    abs != 0.0 && odd_mantissa(abs).1 + digits as i32 == -1
}

/// Splits a finite, positive `abs` into `(m, e)` with `abs == m * 2^e` and `m`
/// odd.
fn odd_mantissa(abs: f64) -> (u64, i32) {
    let bits = abs.to_bits();
    let biased = ((bits >> 52) & 0x7FF) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let (m, e) =
        if biased == 0 { (fraction, -1074) } else { (fraction | (1u64 << 52), biased - 1075) };
    let zeros = m.trailing_zeros();
    (m >> zeros, e + zeros as i32)
}

/// Adds one unit in the last place to an ASCII decimal "ddd.ddd" in place.
/// Returns true if a carry out of the leading digit remains.
fn increment_decimal(s: &mut [u8]) -> bool {
    for c in s.iter_mut().rev() {
        match *c {
            b'.' => continue,
            b'9' => *c = b'0',
            _ => {
                *c += 1;
                return false;
            }
        }
    }
    true
}

/// double_conversion's CreateDecimalRepresentation(): `digits` with the
/// decimal point after `point` digits, padded with zeros to `frac` digits
/// after the point.
fn decimal_representation(o: &mut Out<'_>, digits: &[u8], point: i32, frac: usize) {
    let n = digits.len() as i32;
    if point <= 0 {
        o.push(b'0');
        if frac > 0 {
            o.push(b'.');
            o.pad(b'0', (-point) as usize);
            o.extend(digits);
            o.pad(b'0', frac - (-point) as usize - digits.len());
        }
    } else if point >= n {
        o.extend(digits);
        o.pad(b'0', (point - n) as usize);
        if frac > 0 {
            o.push(b'.');
            o.pad(b'0', frac);
        }
    } else {
        let point = point as usize;
        o.extend(&digits[..point]);
        o.push(b'.');
        o.extend(&digits[point..]);
        o.pad(b'0', frac - (digits.len() - point));
    }
}

fn parse_small_int(s: &[u8]) -> i32 {
    let (neg, s) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    let v = s.iter().fold(0i32, |v, &c| v * 10 + (c - b'0') as i32);
    if neg {
        -v
    } else {
        v
    }
}

// ---------------------------------------------------------------------------
// String -> double
// ---------------------------------------------------------------------------

/// The whitespace double_conversion skips before a number. Narrow strings
/// are passed to it as `char`, so bytes >= 0x80 are negative and never
/// match; UTF-16 strings also skip these code units.
fn is_double_conversion_whitespace<C: CodeUnit>(c: C, wide: bool) -> bool {
    let c = c.get();
    if c < 128 {
        return matches!(c, 9..=13 | 32);
    }
    wide && matches!(c, 160 | 5760 | 6158 | 8192..=8202 | 8232 | 8233 | 8239 | 8287 | 12288 | 65279)
}

/// Scans `s` the way `double_conversion::StringToDoubleConverter` does with
/// `ALLOW_LEADING_SPACES | ALLOW_TRAILING_JUNK`. Returns the range of the
/// number, `None` if double_conversion would call the input junk (value 0,
/// nothing processed), or `Some((start, start))` for an empty number (value
/// 0, processing everything up to `start`).
fn scan_double<C: CodeUnit>(s: &[C], wide: bool) -> Option<(usize, usize)> {
    let len = s.len();
    let at = |i: usize| if i < len { s[i].get() } else { u32::MAX };
    let is_digit = |i: usize| (0x30..=0x39).contains(&at(i));

    let mut i = 0;
    while i < len && is_double_conversion_whitespace(s[i], wide) {
        i += 1;
    }
    let start = i;
    if i == len {
        return Some((start, start));
    }
    if at(i) == 0x2B || at(i) == 0x2D {
        i += 1;
        // A sign followed by nothing, or by a space, is junk.
        if i == len || is_double_conversion_whitespace(s[i], wide) {
            return None;
        }
    }
    let mut leading_zero = false;
    while at(i) == 0x30 {
        leading_zero = true;
        i += 1;
    }
    let mut int_digits = 0;
    while is_digit(i) {
        int_digits += 1;
        i += 1;
    }
    let mut frac_digits = 0;
    if at(i) == 0x2E {
        i += 1;
        if i == len {
            if int_digits == 0 && !leading_zero {
                return None;
            }
            return Some((start, i));
        }
        while is_digit(i) {
            frac_digits += 1;
            i += 1;
        }
    }
    if !leading_zero && int_digits == 0 && frac_digits == 0 {
        return None;
    }
    if at(i) == 0x65 || at(i) == 0x45 {
        // An exponent needs at least one digit; otherwise it is trailing junk.
        let mut j = i + 1;
        if at(j) == 0x2B || at(j) == 0x2D {
            j += 1;
        }
        if is_digit(j) {
            while is_digit(j) {
                j += 1;
            }
            i = j;
        }
    }
    Some((start, i))
}

/// Parses an ASCII number that `scan_double()` accepted.
fn parse_scanned(number: &[u8]) -> f64 {
    let text = core::str::from_utf8(number).expect("scanned numbers are ASCII");
    // Rust's grammar is a superset of what `scan_double()` accepts.
    text.parse().expect("scanned numbers are valid")
}

/// `base::StringToDouble()`. Returns the best-effort value and whether the
/// whole input was a valid, finite number with no leading whitespace.
pub fn string_to_double<C: CodeUnit>(input: &[C], wide: bool) -> (f64, bool) {
    let (value, processed) = match scan_double(input, wide) {
        None => (0.0, 0),
        Some((start, end)) if start == end => (0.0, end),
        Some((start, end)) => {
            let number = &input[start..end];
            let mut stack = [0u8; 128];
            let mut heap = Vec::new();
            let ascii: &mut [u8] = if number.len() <= stack.len() {
                &mut stack[..number.len()]
            } else {
                heap.resize(number.len(), 0);
                &mut heap
            };
            for (a, c) in ascii.iter_mut().zip(number) {
                *a = c.get() as u8;
            }
            (parse_scanned(ascii), end)
        }
    };
    let leading_whitespace = match input.first() {
        Some(c) if wide => is_unicode_whitespace(c.get()),
        Some(c) => is_ascii_whitespace(c.get()),
        None => false,
    };
    let valid =
        !input.is_empty() && value.is_finite() && processed == input.len() && !leading_whitespace;
    (value, valid)
}

/// Narrow-string specialization of `string_to_double()` that parses in place.
pub fn string_to_double8(input: &[u8]) -> (f64, bool) {
    let (value, processed) = match scan_double(input, false) {
        None => (0.0, 0),
        Some((start, end)) if start == end => (0.0, end),
        Some((start, end)) => (parse_scanned(&input[start..end]), end),
    };
    let valid = !input.is_empty()
        && value.is_finite()
        && processed == input.len()
        && !is_ascii_whitespace(u32::from(input[0]));
    (value, valid)
}

// ---------------------------------------------------------------------------
// Hex encoding
// ---------------------------------------------------------------------------

/// Writes two hex digits per byte of `bytes` to `out`, which must be exactly
/// `2 * bytes.len()` long.
pub fn hex_encode_into(bytes: &[u8], out: &mut [u8], uppercase: bool) {
    let table: &[u8; 16] = if uppercase { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    for (&b, pair) in bytes.iter().zip(out.chunks_exact_mut(2)) {
        pair[0] = table[(b >> 4) as usize];
        pair[1] = table[(b & 0xF) as usize];
    }
}

/// Decodes pairs of hex digits from `input` into `out`, which must be at least
/// `input.len() / 2` long. Stops at the first invalid pair. Returns the
/// number of bytes written and whether all of `input` was decoded; an empty
/// or odd-length input is invalid and writes nothing.
pub fn hex_decode_into(input: &[u8], out: &mut [u8]) -> (usize, bool) {
    if input.is_empty() || !input.len().is_multiple_of(2) {
        return (0, false);
    }
    for (i, pair) in input.chunks_exact(2).enumerate() {
        match (digit_value(u32::from(pair[0]), 16), digit_value(u32::from(pair[1]), 16)) {
            (Some(hi), Some(lo)) => out[i] = ((hi << 4) | lo) as u8,
            _ => return (i, false),
        }
    }
    (input.len() / 2, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int_str(v: i64) -> String {
        let mut b = [0u8; MAX_INT_LEN];
        let start = format_i64(v, &mut b);
        String::from_utf8(b[start..].to_vec()).unwrap()
    }

    fn shortest(v: f64) -> String {
        let mut b = [0u8; MAX_SHORTEST_LEN];
        let n = format_double_shortest(v, &mut b);
        String::from_utf8(b[..n].to_vec()).unwrap()
    }

    fn fixed(v: f64, d: i32) -> String {
        let mut b = [0u8; MAX_FIXED_LEN];
        let n = format_double_fixed(v, d, &mut b);
        String::from_utf8(b[..n].to_vec()).unwrap()
    }

    #[test]
    fn integers_to_string() {
        assert_eq!(int_str(0), "0");
        assert_eq!(int_str(-1), "-1");
        assert_eq!(int_str(99), "99");
        assert_eq!(int_str(100), "100");
        assert_eq!(int_str(i64::MIN), "-9223372036854775808");
        assert_eq!(int_str(i64::MAX), "9223372036854775807");
        let mut b = [0u8; MAX_INT_LEN];
        let start = format_u64(u64::MAX, &mut b);
        assert_eq!(&b[start..], b"18446744073709551615");
    }

    #[test]
    fn string_to_integers() {
        assert_eq!(parse_int::<i32, u8>(b"123", 10), (123, true));
        assert_eq!(parse_int::<i32, u8>(b"-2147483648", 10), (i32::MIN, true));
        assert_eq!(parse_int::<i32, u8>(b"2147483648", 10), (i32::MAX, false));
        assert_eq!(parse_int::<i32, u8>(b"-2147483649", 10), (i32::MIN, false));
        assert_eq!(parse_int::<i32, u8>(b"+42", 10), (42, true));
        assert_eq!(parse_int::<i32, u8>(b"++42", 10), (0, false));
        assert_eq!(parse_int::<i32, u8>(b" 42", 10), (42, false));
        assert_eq!(parse_int::<i32, u8>(b"42 ", 10), (42, false));
        assert_eq!(parse_int::<i32, u8>(b"12a3", 10), (12, false));
        assert_eq!(parse_int::<i32, u8>(b"", 10), (0, false));
        assert_eq!(parse_int::<i32, u8>(b"-", 10), (0, false));
        assert_eq!(parse_int::<u32, u8>(b"-1", 10), (0, false));
        assert_eq!(parse_int::<u32, u8>(b"-0", 10), (0, false));
        assert_eq!(parse_int::<u64, u16>(&[0x31, 0x32], 10), (12, true));
        assert_eq!(parse_int::<u64, u16>(&[0x31, 0xFF11], 10), (1, false));
        assert_eq!(
            parse_int::<u128, u8>(b"340282366920938463463374607431768211455", 10),
            (u128::MAX, true)
        );
    }

    #[test]
    fn hex_string_to_integers() {
        assert_eq!(parse_int::<i32, u8>(b"0x7fffffff", 16), (i32::MAX, true));
        assert_eq!(parse_int::<i32, u8>(b"0x80000000", 16), (i32::MAX, false));
        assert_eq!(parse_int::<i32, u8>(b"-0x80000000", 16), (i32::MIN, true));
        assert_eq!(parse_int::<u32, u8>(b"0XFFffFFff", 16), (u32::MAX, true));
        assert_eq!(parse_int::<u32, u8>(b"0x", 16), (0, false));
        assert_eq!(parse_int::<u32, u8>(b"0x0x1", 16), (0, false));
        assert_eq!(parse_int::<u32, u8>(b"ag", 16), (10, false));
    }

    #[test]
    fn double_to_string() {
        assert_eq!(shortest(0.0), "0");
        assert_eq!(shortest(-0.0), "-0");
        assert_eq!(shortest(1.0), "1");
        assert_eq!(shortest(0.5), "0.5");
        assert_eq!(shortest(1.25), "1.25");
        assert_eq!(shortest(1e-6), "0.000001");
        assert_eq!(shortest(1e-7), "1e-7");
        assert_eq!(shortest(1.5e-7), "1.5e-7");
        assert_eq!(shortest(123456789012.0), "123456789012");
        assert_eq!(shortest(1e12), "1e+12");
        assert_eq!(shortest(1.23e300), "1.23e+300");
        assert_eq!(shortest(-5e-324), "-5e-324");
        assert_eq!(shortest(f64::INFINITY), "");
        assert_eq!(shortest(f64::NAN), "");
        assert_eq!(shortest(0.1 + 0.2), "0.30000000000000004");
        // Exactly halfway between two 17-digit candidates: pick the even one.
        assert_eq!(shortest(128870125750206.625), "1.2887012575020662e+14");
    }

    #[test]
    fn double_to_fixed() {
        assert_eq!(fixed(3.14159, 2), "3.14");
        assert_eq!(fixed(0.5, 0), "1");
        assert_eq!(fixed(1.5, 0), "2");
        assert_eq!(fixed(2.5, 0), "3");
        assert_eq!(fixed(0.125, 2), "0.13");
        assert_eq!(fixed(9.5, 0), "10");
        assert_eq!(fixed(99.995, 2), "100.00");
        assert_eq!(fixed(-0.001, 2), "-0.00");
        assert_eq!(fixed(-2.5, 0), "-3");
        assert_eq!(fixed(1.0, 3), "1.000");
        assert_eq!(fixed(9e59, 0).len(), 60);
        assert_eq!(fixed(1e60, 0), "");
        assert_eq!(fixed(1.0, 101), "");
        assert_eq!(fixed(1.0, 100).len(), 102);
        assert_eq!(fixed(f64::NAN, 1), "");
        assert_eq!(fixed(-0.125, 2), "-0.13");
        assert_eq!(fixed(1e40, 2), "10000000000000000303786028427003666890752.00");
        assert_eq!(fixed(1.0 / 3.0, 40), "0.3333333333333333148296162562473909929395");
        assert_eq!(fixed(2.5, 30), "2.500000000000000000000000000000");
        assert_eq!(fixed(0.001, -2), "0");
    }

    #[test]
    fn string_to_doubles() {
        let p = |s: &str| string_to_double8(s.as_bytes());
        assert_eq!(p("1.5"), (1.5, true));
        assert_eq!(p("-1e3"), (-1000.0, true));
        assert_eq!(p("1."), (1.0, true));
        assert_eq!(p(".5"), (0.5, true));
        assert_eq!(p("0.e5"), (0.0, true));
        assert_eq!(p("1e"), (1.0, false));
        assert_eq!(p("1e+"), (1.0, false));
        assert_eq!(p("1.5x"), (1.5, false));
        assert_eq!(p(" 1.5"), (1.5, false));
        assert_eq!(p("1.5 "), (1.5, false));
        assert_eq!(p(""), (0.0, false));
        assert_eq!(p("."), (0.0, false));
        assert_eq!(p("-"), (0.0, false));
        assert_eq!(p("- 1"), (0.0, false));
        assert_eq!(p("1e400"), (f64::INFINITY, false));
        assert_eq!(p("inf"), (0.0, false));
        assert_eq!(p("0x10"), (0.0, false));
        assert!(p("-0").0.is_sign_negative());
        // UTF-16: double_conversion skips U+FEFF but base does not treat it
        // as whitespace, so this is accepted (as it was before).
        assert_eq!(string_to_double(&[0xFEFFu16, 0x35], true), (5.0, true));
        assert_eq!(string_to_double(&[0x00A0u16, 0x35], true), (5.0, false));
        assert_eq!(string_to_double(&[0x0085u16, 0x35], true), (0.0, false));
        let long = "1".repeat(1000);
        let wide: Vec<u16> = long.encode_utf16().collect();
        assert_eq!(string_to_double(&wide, true), p(&long));
    }

    #[test]
    fn hex() {
        let mut out = [0u8; 4];
        hex_encode_into(&[0x01, 0xAB], &mut out, true);
        assert_eq!(&out, b"01AB");
        hex_encode_into(&[0x01, 0xAB], &mut out, false);
        assert_eq!(&out, b"01ab");
        let mut bytes = [0u8; 3];
        assert_eq!(hex_decode_into(b"01aBff", &mut bytes), (3, true));
        assert_eq!(bytes, [0x01, 0xAB, 0xFF]);
        assert_eq!(hex_decode_into(b"01zz", &mut bytes), (1, false));
        assert_eq!(hex_decode_into(b"012", &mut bytes), (0, false));
        assert_eq!(hex_decode_into(b"", &mut bytes), (0, false));
    }
}
