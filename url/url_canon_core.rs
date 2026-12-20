// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of URL component canonicalization
//! (`url/url_canon_{internal,path,query,etc,host,ip}.cc`).
//!
//! This module has no FFI dependency so that it can be unit tested with plain
//! `cargo test`. `url_canon_rust.rs` exposes it to C++ through `cxx`.
//!
//! Every function here mirrors a C++ function of the same purpose, and must
//! produce byte-for-byte the same output. Input is either 8-bit (`u8`, which
//! C++ treats as possibly-invalid UTF-8) or 16-bit (`u16`, possibly-invalid
//! UTF-16), abstracted by the [`Unit`] trait. Output is always 8-bit and goes
//! into an [`Out`], a caller-provided buffer.
//!
//! ## Output protocol
//!
//! C++ owns all memory. It hands Rust the writable tail of its `CanonOutput`
//! buffer. If the output does not fit, Rust keeps going in "counting" mode and
//! [`Out::finish`] returns a length larger than the buffer, which tells C++ to
//! grow the buffer to at least that size and call again. Writing never
//! allocates, and the common case (output fits) is a single pass.

/// One code unit of input: `u8` (UTF-8) or `u16` (UTF-16).
pub trait Unit: Copy + Eq + 'static + Width {
    /// The code unit's numeric value. For `u8` this is the byte value
    /// (0..=255), never sign-extended.
    fn get(self) -> u32;

    /// Mirrors `url::ReadUtfCharLossy()`: decodes the code point that starts
    /// at `s[*i]`. On return `*i` is the index of the last code unit consumed.
    /// Invalid input yields U+FFFD and `false`.
    fn read_char_lossy(s: &[Self], i: &mut usize) -> (u32, bool);

    /// Dispatches to the 8- or 16-bit flavor of `DoComplexHost()`.
    fn complex_host(
        host: &[Self],
        has_non_ascii: bool,
        has_escaped: bool,
        ctx: &mut HostCtx<'_>,
        out: &mut Out<'_>,
    ) -> bool;
}

pub const REPLACEMENT_CHARACTER: u32 = 0xFFFD;

#[inline]
fn is_valid_codepoint(cp: i32) -> bool {
    (0..0xD800).contains(&cp) || (0xE000..=0x10FFFF).contains(&cp)
}

const LEAD3_T1_BITS: &[u8; 16] =
    b"\x20\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x10\x30\x30";
const LEAD4_T1_BITS: &[u8; 16] =
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x1E\x0F\x0F\x0F\x00\x00\x00\x00";

/// Exactly ICU's `U8_NEXT` (`CBU8_NEXT` in base/third_party/icu/icu_utf.h):
/// reads one code point from `s` at `*i`, advances `*i` past it, and returns
/// -1 for ill-formed input after consuming its maximal valid prefix.
fn cbu8_next(s: &[u8], i: &mut usize) -> i32 {
    let len = s.len();
    let mut c = s[*i] as i32;
    *i += 1;
    if c < 0x80 {
        return c;
    }
    let ok = (|| {
        if *i == len {
            return false;
        }
        if c >= 0xE0 {
            if c < 0xF0 {
                // U+0800..U+FFFF except surrogates.
                c &= 0xF;
                let t = s[*i];
                if LEAD3_T1_BITS[c as usize] & (1 << (t >> 5)) == 0 {
                    return false;
                }
                c = (c << 6) | (t & 0x3F) as i32;
            } else {
                // U+10000..U+10FFFF.
                c -= 0xF0;
                if c > 4 {
                    return false;
                }
                let t = s[*i];
                if LEAD4_T1_BITS[(t >> 4) as usize] & (1 << c) == 0 {
                    return false;
                }
                c = (c << 6) | (t & 0x3F) as i32;
                *i += 1;
                if *i == len {
                    return false;
                }
                let t = s[*i].wrapping_sub(0x80);
                if t > 0x3F {
                    return false;
                }
                c = (c << 6) | t as i32;
            }
            // Valid second-to-last trail byte.
            *i += 1;
            if *i == len {
                return false;
            }
        } else {
            // U+0080..U+07FF.
            if c < 0xC2 {
                return false;
            }
            c &= 0x1F;
        }
        // Last trail byte.
        let t = s[*i].wrapping_sub(0x80);
        if t > 0x3F {
            return false;
        }
        c = (c << 6) | t as i32;
        *i += 1;
        true
    })();
    if ok {
        c
    } else {
        -1
    }
}

impl Unit for u8 {
    #[inline(always)]
    fn get(self) -> u32 {
        self as u32
    }

    fn read_char_lossy(s: &[u8], i: &mut usize) -> (u32, bool) {
        let cp = cbu8_next(s, i);
        // ICU leaves the index after the character; C++ wants the last one.
        *i -= 1;
        if is_valid_codepoint(cp) {
            (cp as u32, true)
        } else {
            (REPLACEMENT_CHARACTER, false)
        }
    }

    fn complex_host(
        host: &[u8],
        has_non_ascii: bool,
        has_escaped: bool,
        ctx: &mut HostCtx<'_>,
        out: &mut Out<'_>,
    ) -> bool {
        complex_host8(host, has_non_ascii, has_escaped, ctx, out)
    }
}

impl Unit for u16 {
    #[inline(always)]
    fn get(self) -> u32 {
        self as u32
    }

    fn read_char_lossy(s: &[u16], i: &mut usize) -> (u32, bool) {
        let c = s[*i];
        if (0xD800..0xE000).contains(&c) {
            let is_lead = c < 0xDC00;
            if !is_lead || *i + 1 >= s.len() || !(0xDC00..0xE000).contains(&s[*i + 1]) {
                return (REPLACEMENT_CHARACTER, false);
            }
            let cp = 0x10000 + (((c as u32) - 0xD800) << 10) + ((s[*i + 1] as u32) - 0xDC00);
            *i += 1;
            return (cp, true);
        }
        (c as u32, true)
    }

    fn complex_host(
        host: &[u16],
        has_non_ascii: bool,
        has_escaped: bool,
        ctx: &mut HostCtx<'_>,
        out: &mut Out<'_>,
    ) -> bool {
        complex_host16(host, has_non_ascii, has_escaped, ctx, out)
    }
}

// ---------------------------------------------------------------------------
// Output.
// ---------------------------------------------------------------------------

/// Anything 8- or 16-bit that canonicalization can append to.
pub trait Sink {
    fn push_unit(&mut self, c: u32);

    #[inline]
    fn push_escaped(&mut self, b: u8) {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        self.push_unit(b'%' as u32);
        self.push_unit(HEX[(b >> 4) as usize] as u32);
        self.push_unit(HEX[(b & 0xF) as usize] as u32);
    }
}

impl Sink for Vec<u16> {
    #[inline]
    fn push_unit(&mut self, c: u32) {
        self.push(c as u16);
    }
}

/// A fixed-size output buffer that counts past its end instead of failing.
///
/// Positions are in the buffer's own coordinates: index 0 is the first byte
/// of the slice that C++ handed over (which may already hold `len` bytes of
/// earlier output, for path resolution that has to look back).
pub struct Out<'a> {
    buf: &'a mut [u8],
    len: usize,
    overflow: bool,
}

impl<'a> Out<'a> {
    /// `buf[..len]` is earlier output that may be read back.
    pub fn new(buf: &'a mut [u8], len: usize) -> Self {
        let overflow = len > buf.len();
        Out { buf, len, overflow }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    pub fn push(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
        } else {
            self.overflow = true;
        }
        self.len += 1;
    }

    #[inline]
    pub fn extend(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.copy_from_slice(bytes);
        } else {
            self.overflow = true;
        }
        self.len = end;
    }

    /// The byte at `i`, or 0 if it was lost to overflow.
    #[inline(always)]
    pub fn at(&self, i: usize) -> u8 {
        self.buf.get(i).copied().unwrap_or(0)
    }

    #[inline(always)]
    pub fn set_len(&mut self, len: usize) {
        self.len = len;
    }

    /// Inserts `bytes` at `pos`, moving what follows. `pos` must be at most
    /// `len()`.
    pub fn insert(&mut self, pos: usize, bytes: &[u8]) {
        let old_len = self.len;
        self.len += bytes.len();
        if self.overflow || self.len > self.buf.len() {
            self.overflow = true;
            return;
        }
        self.buf.copy_within(pos..old_len, pos + bytes.len());
        self.buf[pos..pos + bytes.len()].copy_from_slice(bytes);
    }

    /// Output written since `from`. Truncated (and so meaningless) after an
    /// overflow; callers that read back only rely on it when the run will be
    /// kept, which an overflowed run never is.
    pub fn view(&self, from: usize) -> &[u8] {
        let end = self.len.min(self.buf.len());
        &self.buf[from.min(end)..end]
    }

    /// The final length if everything fit, otherwise a size to grow the
    /// buffer to before retrying (always larger than the buffer).
    pub fn finish(&self) -> usize {
        if self.overflow {
            self.len.max(self.buf.len() + 1)
        } else {
            self.len
        }
    }
}

impl Sink for Out<'_> {
    #[inline(always)]
    fn push_unit(&mut self, c: u32) {
        self.push(c as u8);
    }
}

// ---------------------------------------------------------------------------
// Character tables (url_canon_internal.h).
// ---------------------------------------------------------------------------

pub const CHAR_QUERY: u8 = 1;
pub const CHAR_USERINFO: u8 = 2;
pub const CHAR_IPV4: u8 = 4;
pub const CHAR_HEX: u8 = 8;
pub const CHAR_DEC: u8 = 16;
pub const CHAR_OCT: u8 = 32;

const fn build_shared_char_types() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut c = 0x21;
    while c <= 0x7E {
        let b = c as u8;
        let mut v = 0;
        if !matches!(b, b'"' | b'#' | b'\'' | b'<' | b'>') {
            v |= CHAR_QUERY;
        }
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'$'
                    | b'%'
                    | b'&'
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b'-'
                    | b'.'
                    | b'_'
                    | b'~'
            )
        {
            v |= CHAR_USERINFO;
        }
        if b.is_ascii_hexdigit() || matches!(b, b'.' | b'x' | b'X') {
            v |= CHAR_IPV4;
        }
        if b.is_ascii_hexdigit() {
            v |= CHAR_HEX;
        }
        if b.is_ascii_digit() {
            v |= CHAR_DEC;
        }
        if b >= b'0' && b <= b'7' {
            v |= CHAR_OCT;
        }
        t[c] = v;
        c += 1;
    }
    t
}

static SHARED_CHAR_TYPES: [u8; 256] = build_shared_char_types();

#[inline(always)]
fn is_char_of_type(c: u8, ty: u8) -> bool {
    SHARED_CHAR_TYPES[c as usize] & ty != 0
}

#[inline(always)]
fn is_hex_char(c: u8) -> bool {
    is_char_of_type(c, CHAR_HEX)
}

#[inline(always)]
fn hex_value(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    }
}

#[inline(always)]
fn is_slash_or_backslash(c: u32) -> bool {
    c == b'/' as u32 || c == b'\\' as u32
}

/// Mirrors `url::DecodeEscaped()`: if `spec[*i]` (a '%') starts a valid
/// `%XX` sequence, returns its value and moves `*i` to the last hex digit.
#[inline]
pub fn decode_escaped<T: Unit>(spec: &[T], i: &mut usize) -> Option<u8> {
    if *i + 3 > spec.len() {
        return None;
    }
    let (a, b) = (spec[*i + 1].get(), spec[*i + 2].get());
    if a > 0xFF || b > 0xFF || !is_hex_char(a as u8) || !is_hex_char(b as u8) {
        return None;
    }
    *i += 2;
    Some((hex_value(a as u8) << 4) | hex_value(b as u8))
}

/// Mirrors `url::IsDot()`: the length of a '.' or "%2e" at the start of
/// `spec`, or 0.
#[inline]
fn is_dot<T: Unit>(spec: &[T]) -> usize {
    if spec[0].get() == b'.' as u32 {
        return 1;
    }
    if spec.len() >= 3
        && spec[0].get() == b'%' as u32
        && spec[1].get() == b'2' as u32
        && (spec[2].get() | 0x20) == b'e' as u32
    {
        return 3;
    }
    0
}

// ---------------------------------------------------------------------------
// UTF helpers (url_canon_internal.{h,cc}).
// ---------------------------------------------------------------------------

#[inline]
pub fn utf8_encode(cp: u32, buf: &mut [u8; 4]) -> &[u8] {
    if cp <= 0x7F {
        buf[0] = cp as u8;
        &buf[..1]
    } else if cp <= 0x7FF {
        buf[0] = 0xC0 | (cp >> 6) as u8;
        buf[1] = 0x80 | (cp & 0x3F) as u8;
        &buf[..2]
    } else if cp <= 0xFFFF {
        buf[0] = 0xE0 | (cp >> 12) as u8;
        buf[1] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        buf[2] = 0x80 | (cp & 0x3F) as u8;
        &buf[..3]
    } else {
        buf[0] = 0xF0 | (cp >> 18) as u8;
        buf[1] = 0x80 | ((cp >> 12) & 0x3F) as u8;
        buf[2] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        buf[3] = 0x80 | (cp & 0x3F) as u8;
        &buf[..4]
    }
}

/// `AppendUtf8EscapedValue()`.
#[inline]
fn append_utf8_escaped_value<S: Sink>(cp: u32, out: &mut S) {
    let mut buf = [0; 4];
    for &b in utf8_encode(cp, &mut buf) {
        out.push_escaped(b);
    }
}

/// `AppendUtf8EscapedChar()`.
#[inline]
fn append_utf8_escaped_char<T: Unit>(s: &[T], i: &mut usize, out: &mut Out<'_>) -> bool {
    let (cp, ok) = T::read_char_lossy(s, i);
    append_utf8_escaped_value(cp, out);
    ok
}

/// `ConvertUtf16ToUtf8()`.
pub fn convert_utf16_to_utf8(input: &[u16], out: &mut Out<'_>) -> bool {
    let mut ok = true;
    let mut i = 0;
    let mut buf = [0; 4];
    while i < input.len() {
        let c = input[i];
        if c < 0x80 {
            out.push(c as u8);
        } else {
            let (cp, valid) = u16::read_char_lossy(input, &mut i);
            ok &= valid;
            out.extend(utf8_encode(cp, &mut buf));
        }
        i += 1;
    }
    ok
}

/// A UTF-16 destination.
pub trait Sink16 {
    fn push16(&mut self, c: u16);
}

impl Sink16 for Vec<u16> {
    #[inline]
    fn push16(&mut self, c: u16) {
        self.push(c);
    }
}

/// `ConvertUtf8ToUtf16()`. Never writes more than `input.len()` units.
pub fn convert_utf8_to_utf16<S: Sink16>(input: &[u8], out: &mut S) -> bool {
    let mut ok = true;
    let mut i = 0;
    while i < input.len() {
        let c = input[i];
        if c < 0x80 {
            out.push16(c as u16);
        } else {
            let (cp, valid) = u8::read_char_lossy(input, &mut i);
            ok &= valid;
            if cp > 0xFFFF {
                out.push16(((cp >> 10) + 0xD7C0) as u16);
                out.push16(((cp & 0x3FF) | 0xDC00) as u16);
            } else {
                out.push16(cp as u16);
            }
        }
        i += 1;
    }
    ok
}

/// Length of the longest prefix of `s` made only of bytes that a query never
/// escapes, checked 16 bytes at a time so the compiler can vectorize it.
/// (It conservatively treats '!' as unsafe, as the C++ SIMD version does.)
fn initial_query_safe_len(s: &[u8]) -> usize {
    let mut i = 0;
    for chunk in s.chunks_exact(16) {
        let ok = chunk.iter().fold(true, |acc, &b| {
            acc & (0x24..=0x7E).contains(&b) & (b != 0x27) & (b != 0x3C) & (b != 0x3E)
        });
        if !ok {
            break;
        }
        i += 16;
    }
    i
}

const MINIMUM_LENGTH_FOR_SIMD: usize = 50;

/// `AppendStringOfType()`, for `CHAR_QUERY` or `CHAR_USERINFO`.
pub fn append_string_of_type<T: Unit>(source: &[T], ty: u8, out: &mut Out<'_>) {
    let mut i = 0;
    if !T::IS_WIDE && ty == CHAR_QUERY && source.len() >= MINIMUM_LENGTH_FOR_SIMD {
        let bytes = T::as_bytes(source).expect("narrow input");
        i = initial_query_safe_len(bytes);
        out.extend(&bytes[..i]);
    }
    while i < source.len() {
        let c = source[i].get();
        if c >= 0x80 {
            let (cp, _) = T::read_char_lossy(source, &mut i);
            append_utf8_escaped_value(cp, out);
        } else if is_char_of_type(c as u8, ty) {
            out.push(c as u8);
        } else {
            out.push_escaped(c as u8);
        }
        i += 1;
    }
}

/// Lets generic code get at the raw bytes of 8-bit input.
pub trait Width {
    const IS_WIDE: bool;
    fn as_bytes(s: &[Self]) -> Option<&[u8]>
    where
        Self: Sized;
}

impl Width for u8 {
    const IS_WIDE: bool = false;
    fn as_bytes(s: &[u8]) -> Option<&[u8]> {
        Some(s)
    }
}

impl Width for u16 {
    const IS_WIDE: bool = true;
    fn as_bytes(_: &[u16]) -> Option<&[u8]> {
        None
    }
}

/// `AppendRaw8BitQueryString()`: escapes the output of a charset converter.
pub fn append_raw_8bit_query(source: &[u8], out: &mut Out<'_>) {
    for &c in source {
        if is_char_of_type(c, CHAR_QUERY) {
            out.push(c);
        } else {
            out.push_escaped(c);
        }
    }
}

/// `AppendInvalidNarrowString()`.
pub fn append_invalid_narrow_string<T: Unit>(input: &[T], out: &mut Out<'_>) {
    let mut i = 0;
    while i < input.len() {
        let c = input[i].get();
        if c >= 0x80 {
            append_utf8_escaped_char(input, &mut i, out);
        } else if c <= b' ' as u32 || c == 0x7F {
            out.push_escaped(c as u8);
        } else {
            out.push(c as u8);
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Scheme, ref and port (url_canon_etc.cc).
// ---------------------------------------------------------------------------

const fn build_scheme_canonical() -> [u8; 128] {
    let mut t = [0u8; 128];
    let mut c = 0;
    while c < 128 {
        let b = c as u8;
        t[c] = if b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.' {
            b.to_ascii_lowercase()
        } else {
            0
        };
        c += 1;
    }
    t
}

static SCHEME_CANONICAL: [u8; 128] = build_scheme_canonical();

/// `DoScheme()`: writes the canonical scheme followed by ':'.
pub fn canonicalize_scheme<T: Unit>(input: &[T], out: &mut Out<'_>) -> bool {
    if input.is_empty() {
        out.push(b':');
        return false;
    }
    let mut success = true;
    let mut i = 0;
    while i < input.len() {
        let c = input[i].get();
        let mut replacement = 0;
        if c < 0x80 && (i != 0 || (c as u8).is_ascii_alphabetic()) {
            replacement = SCHEME_CANONICAL[c as usize];
        }
        if replacement != 0 {
            out.push(replacement);
        } else if c == b'%' as u32 {
            success = false;
            out.push(b'%');
        } else {
            success = false;
            append_utf8_escaped_char(input, &mut i, out);
        }
        i += 1;
    }
    out.push(b':');
    success
}

const fn build_fragment_escape() -> [bool; 128] {
    let mut t = [false; 128];
    let mut c = 0;
    while c < 128 {
        t[c] = c <= 0x20 || c == 0x7F || matches!(c as u8, b'"' | b'<' | b'>' | b'`');
        c += 1;
    }
    t
}

static FRAGMENT_ESCAPE: [bool; 128] = build_fragment_escape();

/// `DoCanonicalizeRef()`: the part after '#'.
pub fn canonicalize_ref<T: Unit>(input: &[T], out: &mut Out<'_>) {
    let mut i = 0;
    while i < input.len() {
        let c = input[i].get();
        if c < 0x80 {
            if FRAGMENT_ESCAPE[c as usize] {
                out.push_escaped(c as u8);
            } else {
                out.push(c as u8);
            }
        } else {
            append_utf8_escaped_char(input, &mut i, out);
        }
        i += 1;
    }
}

pub const PORT_UNSPECIFIED: i32 = -1;
pub const PORT_INVALID: i32 = -2;

/// `url::ParsePort()` on a whole string.
pub fn parse_port<T: Unit>(port: &[T]) -> i32 {
    if port.is_empty() {
        return PORT_UNSPECIFIED;
    }
    let digits = match port.iter().position(|c| c.get() != b'0' as u32) {
        Some(start) => &port[start..],
        None => return 0, // All digits were 0.
    };
    if digits.len() > 5 {
        return PORT_INVALID;
    }
    let mut value = 0i32;
    for c in digits {
        let c = c.get();
        if !(b'0' as u32..=b'9' as u32).contains(&c) {
            return PORT_INVALID;
        }
        value = value * 10 + (c - b'0' as u32) as i32;
    }
    if value > 65535 {
        PORT_INVALID
    } else {
        value
    }
}

fn append_decimal(mut v: u32, out: &mut Out<'_>) {
    let mut buf = [0u8; 10];
    let mut n = buf.len();
    loop {
        n -= 1;
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out.extend(&buf[n..]);
}

pub enum PortOutcome {
    /// No port in the output (none given, or the scheme's default).
    Omitted,
    /// ':' and the port were written.
    Written { success: bool },
}

/// `DoPort()` for a present port.
pub fn canonicalize_port<T: Unit>(port: &[T], default_port: i32, out: &mut Out<'_>) -> PortOutcome {
    let num = parse_port(port);
    if num == PORT_UNSPECIFIED || num == default_port {
        return PortOutcome::Omitted;
    }
    out.push(b':');
    if num == PORT_INVALID {
        append_invalid_narrow_string(port, out);
        return PortOutcome::Written { success: false };
    }
    append_decimal(num as u32, out);
    PortOutcome::Written { success: true }
}

// ---------------------------------------------------------------------------
// Whitespace removal (url_canon_etc.cc).
// ---------------------------------------------------------------------------

pub enum Whitespace {
    /// The input has no tab or newline: use it as is.
    Unchanged,
    /// A "data:" URL: use the input from this offset.
    TrimmedFrom(usize),
    /// The input without its tabs and newlines was written to the output,
    /// this many units long.
    Removed(usize),
}

#[inline(always)]
fn is_removable_whitespace(c: u32) -> bool {
    c == b'\r' as u32 || c == b'\n' as u32 || c == b'\t' as u32
}

/// `DoRemoveUrlWhitespace()`. `out` must be at least `input.len()` long.
pub fn remove_url_whitespace<T: Unit>(
    input: &[T],
    out: &mut [T],
    potentially_dangling_markup: &mut bool,
) -> Whitespace {
    if !input.iter().any(|c| is_removable_whitespace(c.get())) {
        return Whitespace::Unchanged;
    }
    let start = input.iter().take_while(|c| is_removable_whitespace(c.get())).count();
    let trimmed = &input[start..];
    if trimmed.len() > 5
        && trimmed[..5]
            .iter()
            .zip(b"data:")
            .all(|(c, &d)| c.get() < 0x80 && (c.get() as u8).to_ascii_lowercase() == d)
    {
        return Whitespace::TrimmedFrom(start);
    }
    let mut n = 0;
    for &c in input {
        if !is_removable_whitespace(c.get()) {
            if c.get() == b'<' as u32 {
                *potentially_dangling_markup = true;
            }
            out[n] = c;
            n += 1;
        }
    }
    Whitespace::Removed(n)
}

// ---------------------------------------------------------------------------
// Paths (url_canon_path.cc).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CanonMode {
    Special,
    NonSpecial,
    File,
}

impl CanonMode {
    #[inline]
    fn is_special_or_file(self) -> bool {
        self != CanonMode::NonSpecial
    }
}

/// Feature flags from url_features.h, read by the C++ caller.
#[derive(Clone, Copy, Default, Debug)]
pub struct Features {
    pub preserve_percent_encoded_dot_in_path: bool,
    pub non_special_leading_slash_handling: bool,
    pub disallow_space_in_host: bool,
}

const PATH_PASS: u8 = 0;
const PATH_SPECIAL: u8 = 1;
const PATH_ESCAPE: u8 = 3; // ESCAPE_BIT | SPECIAL

const fn build_path_lookup() -> [u8; 256] {
    let mut t = [PATH_ESCAPE; 256];
    let mut c = 0x21;
    while c < 0x7F {
        t[c] = if matches!(
            c as u8,
            b'"' | b'#' | b'%' | b'<' | b'>' | b'?' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
        ) {
            PATH_ESCAPE
        } else if c == b'.' as usize {
            PATH_SPECIAL
        } else {
            PATH_PASS
        };
        c += 1;
    }
    t
}

static PATH_LOOKUP: [u8; 256] = build_path_lookup();

enum DotDisposition {
    NotADirectory,
    DirectoryCur,
    DirectoryUp,
}

/// `ClassifyAfterDot()`: returns the disposition and how many units after
/// the dot it consumed.
fn classify_after_dot<T: Unit>(spec: &[T]) -> (DotDisposition, usize) {
    if spec.is_empty() {
        return (DotDisposition::DirectoryCur, 0);
    }
    if is_slash_or_backslash(spec[0].get()) {
        return (DotDisposition::DirectoryCur, 1);
    }
    let second = is_dot(spec);
    if second > 0 {
        let after = &spec[second..];
        if after.is_empty() {
            return (DotDisposition::DirectoryUp, second);
        }
        if is_slash_or_backslash(after[0].get()) {
            return (DotDisposition::DirectoryUp, second + 1);
        }
    }
    (DotDisposition::NotADirectory, 0)
}

/// `BackUpToPreviousSlash()`.
fn back_up_to_previous_slash(path_begin: usize, out: &mut Out<'_>) {
    let mut i = out.len() - 1;
    if i == path_begin {
        return;
    }
    loop {
        i -= 1;
        if out.at(i) == b'/' || i <= path_begin {
            break;
        }
    }
    out.set_len(i + 1);
}

/// `DoPartialPathInternal()`. `path_begin` is in `out` coordinates.
pub fn canonicalize_partial_path_internal<T: Unit>(
    path: &[T],
    path_begin: usize,
    mode: CanonMode,
    features: Features,
    out: &mut Out<'_>,
) -> bool {
    let preserve = features.preserve_percent_encoded_dot_in_path;
    let mut success = true;
    let mut i = 0;
    while i < path.len() {
        let c = path[i].get();
        if T::IS_WIDE && c >= 0x80 {
            success &= append_utf8_escaped_char(path, &mut i, out);
            i += 1;
            continue;
        }
        let b = c as u8;
        let flags = PATH_LOOKUP[b as usize];
        if flags & PATH_SPECIAL == 0 {
            // Copy the whole run of ordinary characters at once.
            if let Some(bytes) = T::as_bytes(path) {
                let run = bytes[i..]
                    .iter()
                    .take_while(|&&b| PATH_LOOKUP[b as usize] == PATH_PASS)
                    .count();
                out.extend(&bytes[i..i + run]);
                i += run;
            } else {
                out.push(b);
                i += 1;
            }
            continue;
        }
        let dotlen = is_dot(&path[i..]);
        if dotlen > 0 {
            let push_dot = |out: &mut Out<'_>| {
                if dotlen == 3 && preserve {
                    out.push(b'%');
                    out.push(b'2');
                    out.push(path[i + 2].get() as u8);
                } else {
                    out.push(b'.');
                }
            };
            if out.len() > path_begin && out.at(out.len() - 1) == b'/' {
                let (disposition, consumed) = classify_after_dot(&path[i + dotlen..]);
                match disposition {
                    DotDisposition::NotADirectory => {
                        push_dot(out);
                        i += dotlen;
                    }
                    DotDisposition::DirectoryCur => i += dotlen + consumed,
                    DotDisposition::DirectoryUp => {
                        back_up_to_previous_slash(path_begin, out);
                        i += dotlen + consumed;
                    }
                }
            } else {
                push_dot(out);
                i += dotlen;
            }
            continue;
        }
        if b == b'\\' {
            out.push(if mode.is_special_or_file() { b'/' } else { b'\\' });
        } else if b == b'%' {
            if decode_escaped(path, &mut i).is_some() {
                out.push(b'%');
                out.push(path[i - 1].get() as u8);
                out.push(path[i].get() as u8);
            } else {
                out.push(b'%');
            }
        } else {
            out.push_escaped(b);
        }
        i += 1;
    }
    success
}

/// `DoPath()` for a present path, written at the start of `out`.
pub fn canonicalize_path<T: Unit>(
    path: &[T],
    mode: CanonMode,
    features: Features,
    out: &mut Out<'_>,
) -> bool {
    let begin = out.len();
    if path.is_empty() {
        if mode.is_special_or_file() {
            out.push(b'/');
        }
        return true;
    }
    let first = path[0].get();
    let has_leading_slash = if features.non_special_leading_slash_handling {
        first == b'/' as u32 || (mode.is_special_or_file() && first == b'\\' as u32)
    } else {
        is_slash_or_backslash(first)
    };
    if !has_leading_slash {
        out.push(b'/');
    }
    canonicalize_partial_path_internal(path, begin, mode, features, out)
}

// ---------------------------------------------------------------------------
// IP addresses (url_canon_ip.{h,cc}).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Family {
    #[default]
    Neutral = 0,
    Broken = 1,
    Ipv4 = 2,
    Ipv6 = 3,
}

/// Mirrors `url::CanonHostInfo`. `out_host` is a `url::Component`
/// (`len == -1` means invalid).
#[derive(Clone, Copy, Debug)]
pub struct HostInfo {
    pub family: Family,
    pub num_ipv4_components: i32,
    pub address: [u8; 16],
    pub out_host_begin: i32,
    pub out_host_len: i32,
}

impl Default for HostInfo {
    fn default() -> Self {
        HostInfo {
            family: Family::Neutral,
            num_ipv4_components: 0,
            address: [0; 16],
            out_host_begin: 0,
            out_host_len: -1,
        }
    }
}

impl HostInfo {
    pub fn is_ip_address(&self) -> bool {
        matches!(self.family, Family::Ipv4 | Family::Ipv6)
    }
}

/// `StringToUint64WithBase()` on already-validated digits.
fn digits_to_u64(digits: &[u8], base: u64) -> u64 {
    let mut r = 0u64;
    for &d in digits {
        let v = match d {
            b'0'..=b'9' => d - b'0',
            b'a'..=b'z' => d - b'a' + 10,
            b'A'..=b'Z' => d - b'A' + 10,
            _ => break,
        } as u64;
        if v >= base {
            break;
        }
        r = r.wrapping_mul(base).wrapping_add(v);
    }
    r
}

/// `IPv4ComponentToNumber()`.
fn ipv4_component_to_number<T: Unit>(component: &[T], number: &mut u32) -> Family {
    if component.is_empty() {
        return Family::Neutral;
    }
    let len = component.len();
    let (ty, base, mut prefix) = if component[0].get() == b'0' as u32 {
        if len == 1 {
            (CHAR_DEC, 10, 0)
        } else if component[1].get() | 0x20 == b'x' as u32 {
            (CHAR_HEX, 16, 2)
        } else {
            (CHAR_OCT, 8, 1)
        }
    } else {
        (CHAR_DEC, 10, 0)
    };
    while prefix < len && component[prefix].get() == b'0' as u32 {
        prefix += 1;
    }
    const MAX_COMPONENT_LEN: usize = 16;
    let mut buf = [0u8; MAX_COMPONENT_LEN];
    let mut n = 0;
    let mut may_be_broken_octal = false;
    for c in &component[prefix..] {
        let c = c.get();
        if c >= 0x80 {
            return Family::Neutral;
        }
        let c = c as u8;
        if !is_char_of_type(c, ty) {
            if is_char_of_type(c, CHAR_DEC) {
                may_be_broken_octal = true;
            } else {
                return Family::Neutral;
            }
        }
        if n < MAX_COMPONENT_LEN {
            buf[n] = c;
            n += 1;
        }
    }
    if may_be_broken_octal {
        return Family::Broken;
    }
    let num = digits_to_u64(&buf[..n], base);
    if num > u32::MAX as u64 {
        return Family::Broken;
    }
    *number = num as u32;
    Family::Ipv4
}

/// `IPv4AddressToNumber()`. `address` must be at least 4 bytes; like the C++
/// it may be partly written even when the result is not `Ipv4`.
pub fn ipv4_address_to_number<T: Unit>(
    host: &[T],
    address: &mut [u8],
    num_ipv4_components: &mut i32,
) -> Family {
    let mut host = host;
    if let Some(last) = host.last()
        && last.get() == b'.' as u32
    {
        host = &host[..host.len() - 1];
    }
    if host.is_empty() {
        return Family::Neutral;
    }
    let mut values = [0u32; 4];
    let mut existing = 0usize;
    let mut end = host.len();
    let mut pos = end;
    loop {
        if pos != 0 && host[pos - 1].get() != b'.' as u32 {
            pos -= 1;
            continue;
        }
        let family = ipv4_component_to_number(&host[pos..end], &mut values[existing]);
        if family == Family::Neutral && existing == 0 {
            return Family::Neutral;
        }
        if family != Family::Ipv4 {
            return Family::Broken;
        }
        existing += 1;
        if pos == 0 {
            break;
        }
        if existing == 4 {
            return Family::Broken;
        }
        end = pos - 1;
        pos -= 1;
    }
    for i in (1..existing).rev() {
        if values[i] > 0xFF {
            return Family::Broken;
        }
        address[existing - i - 1] = values[i] as u8;
    }
    let mut last = values[0];
    for i in (existing..=4).rev() {
        address[i - 1] = last as u8;
        last >>= 8;
    }
    if last != 0 {
        return Family::Broken;
    }
    *num_ipv4_components = existing as i32;
    Family::Ipv4
}

struct Ipv6Parsed {
    hex_components: [(usize, usize); 8],
    num_hex_components: usize,
    index_of_contraction: i32,
    ipv4_component: Option<(usize, usize)>,
}

/// `DoParseIPv6()`.
fn parse_ipv6<T: Unit>(host: &[T]) -> Option<Ipv6Parsed> {
    let mut p = Ipv6Parsed {
        hex_components: [(0, 0); 8],
        num_hex_components: 0,
        index_of_contraction: -1,
        ipv4_component: None,
    };
    if host.is_empty() {
        return None;
    }
    let end = host.len();
    let mut cur_begin = 0;
    let mut i = 0;
    loop {
        let is_colon = i < end && host[i].get() == b':' as u32;
        let is_contraction = is_colon && i < end - 1 && host[i + 1].get() == b':' as u32;
        if is_colon || i == end {
            let len = i - cur_begin;
            if len > 4 {
                return None;
            }
            if len == 0
                && !((is_contraction && i == 0)
                    || (i == end && p.index_of_contraction == p.num_hex_components as i32))
            {
                return None;
            }
            if len > 0 {
                if p.num_hex_components >= 8 {
                    return None;
                }
                p.hex_components[p.num_hex_components] = (cur_begin, len);
                p.num_hex_components += 1;
            }
        }
        if i == end {
            break;
        }
        if is_contraction {
            if p.index_of_contraction != -1 {
                return None;
            }
            p.index_of_contraction = p.num_hex_components as i32;
            i += 1;
        }
        if is_colon {
            cur_begin = i + 1;
        } else {
            let c = host[i].get();
            if c >= 0x80 {
                return None;
            }
            let c = c as u8;
            if !is_hex_char(c) {
                if is_char_of_type(c, CHAR_IPV4) {
                    p.ipv4_component = Some((cur_begin, end - cur_begin));
                    break;
                }
                return None;
            }
        }
        i += 1;
    }
    Some(p)
}

/// `IPv6AddressToNumber()`: `host` includes the brackets.
pub fn ipv6_address_to_number<T: Unit>(host: &[T], address: &mut [u8]) -> bool {
    let n = host.len();
    if n == 0 || host[0].get() != b'[' as u32 || host[n - 1].get() != b']' as u32 {
        return false;
    }
    let trimmed = &host[1..n - 1];
    let Some(p) = parse_ipv6(trimmed) else {
        return false;
    };
    // CheckIPv6ComponentsSize().
    let mut without = p.num_hex_components as i32 * 2;
    if p.ipv4_component.is_some() {
        without += 4;
    }
    let mut contraction = 0;
    if p.index_of_contraction != -1 {
        contraction = (16 - without).max(2);
    }
    if without + contraction != 16 {
        return false;
    }
    let mut cur = 0;
    for i in 0..=p.num_hex_components {
        if i as i32 == p.index_of_contraction {
            for _ in 0..contraction {
                address[cur] = 0;
                cur += 1;
            }
        }
        if i != p.num_hex_components {
            let (b, l) = p.hex_components[i];
            let mut digits = [0u8; 4];
            for (d, c) in digits.iter_mut().zip(&trimmed[b..b + l]) {
                *d = c.get() as u8;
            }
            let v = digits_to_u64(&digits[..l], 16) as u16;
            address[cur] = (v >> 8) as u8;
            address[cur + 1] = v as u8;
            cur += 2;
        }
    }
    if let Some((b, l)) = p.ipv4_component {
        let trailing_dot = l > 0 && trimmed[b + l - 1].get() == b'.' as u32;
        let mut components = 0;
        if ipv4_address_to_number(&trimmed[b..b + l], &mut address[cur..], &mut components)
            != Family::Ipv4
        {
            return false;
        }
        if components != 4 || trailing_dot {
            return false;
        }
    }
    true
}

/// `AppendIPv4Address()`.
pub fn append_ipv4_address(address: &[u8], out: &mut Out<'_>) {
    for (i, &b) in address[..4].iter().enumerate() {
        append_decimal(b as u32, out);
        if i != 3 {
            out.push(b'.');
        }
    }
}

/// `ChooseIPv6ContractionRange()`: the longest run (more than one group) of
/// zero groups, as (begin, len) in bytes, or None.
fn choose_ipv6_contraction_range(address: &[u8]) -> Option<(usize, usize)> {
    let mut max: Option<(usize, usize)> = None;
    let mut cur: Option<(usize, usize)> = None;
    for i in (0..16).step_by(2) {
        let is_zero = address[i] == 0 && address[i + 1] == 0;
        if is_zero {
            let r = cur.get_or_insert((i, 0));
            r.1 += 2;
        }
        if !is_zero || i == 14 {
            if let Some(c) = cur
                && c.1 > 2
                && c.1 as i32 > max.map_or(-1, |m| m.1 as i32)
            {
                max = Some(c);
            }
            cur = None;
        }
    }
    max
}

/// `AppendIPv6Address()`.
pub fn append_ipv6_address(address: &[u8], out: &mut Out<'_>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let range = choose_ipv6_contraction_range(address);
    let mut i = 0;
    while i <= 14 {
        if let Some((begin, len)) = range.filter(|r| r.0 == i && r.1 > 0) {
            if i == 0 {
                out.push(b':');
            }
            out.push(b':');
            i = begin + len;
        } else {
            let x = (address[i] as u16) << 8 | address[i + 1] as u16;
            i += 2;
            let mut started = false;
            for shift in [12, 8, 4, 0] {
                let d = (x >> shift) & 0xF;
                if d != 0 || started || shift == 0 {
                    out.push(HEX[d as usize]);
                    started = true;
                }
            }
            if i < 16 {
                out.push(b':');
            }
        }
    }
}

/// `DoCanonicalizeIPv4Address()`.
fn canonicalize_ipv4_address<T: Unit>(host: &[T], out: &mut Out<'_>, info: &mut HostInfo) -> bool {
    info.family = ipv4_address_to_number(host, &mut info.address, &mut info.num_ipv4_components);
    match info.family {
        Family::Ipv4 => {
            info.out_host_begin = out.len() as i32;
            append_ipv4_address(&info.address, out);
            info.out_host_len = out.len() as i32 - info.out_host_begin;
            true
        }
        Family::Broken => true,
        _ => false,
    }
}

/// `DoCanonicalizeIPv6Address()`.
pub fn canonicalize_ipv6_address<T: Unit>(
    host: &[T],
    out: &mut Out<'_>,
    info: &mut HostInfo,
) -> bool {
    if !ipv6_address_to_number(host, &mut info.address) {
        if host.iter().any(|c| matches!(c.get(), 0x5B | 0x5D | 0x3A)) {
            info.family = Family::Broken;
            return true;
        }
        info.family = Family::Neutral;
        return false;
    }
    info.out_host_begin = out.len() as i32;
    out.push(b'[');
    append_ipv6_address(&info.address, out);
    out.push(b']');
    info.out_host_len = out.len() as i32 - info.out_host_begin;
    info.family = Family::Ipv6;
    true
}

/// `CanonicalizeIPAddress()`.
pub fn canonicalize_ip_address<T: Unit>(host: &[T], out: &mut Out<'_>, info: &mut HostInfo) {
    if !canonicalize_ipv4_address(host, out, info) {
        canonicalize_ipv6_address(host, out, info);
    }
}

// ---------------------------------------------------------------------------
// Hosts (url_canon_host.cc).
// ---------------------------------------------------------------------------

const ESC: u8 = 0xFF;

const fn build_host_lookup() -> [u8; 128] {
    let mut t = [0u8; 128];
    let mut c = 0x20;
    while c < 0x7F {
        let b = c as u8;
        t[c] = match b {
            b' ' | b'*' => ESC,
            b'#' | b'%' | b'/' | b'<' | b'>' | b'?' | b'@' | b'\\' | b'^' | b'|' => 0,
            _ => b.to_ascii_lowercase(),
        };
        c += 1;
    }
    t
}

static HOST_LOOKUP: [u8; 128] = build_host_lookup();

#[inline]
fn is_forbidden_host_code_point(c: u32) -> bool {
    matches!(
        c,
        0x00 | 0x09
            | 0x0A
            | 0x0D
            | 0x20
            | 0x23
            | 0x2F
            | 0x3A
            | 0x3C
            | 0x3E
            | 0x3F
            | 0x40
            | 0x5B
            | 0x5C
            | 0x5D
            | 0x5E
            | 0x7C
    )
}

const MAX_HOST_BUFFER_LENGTH: usize = 253 * 5;

/// What host canonicalization needs from its caller: feature flags and
/// `url::IDNToASCII()`, which stays in C++ because it calls ICU.
pub struct HostCtx<'a> {
    pub mode: CanonMode,
    pub features: Features,
    /// Converts a URL-escaped UTF-16 host to ASCII, appending to the Vec.
    pub idn_to_ascii: &'a mut dyn FnMut(&[u16], &mut Vec<u16>) -> bool,
}

/// `DoSimpleHost()`. Returns (success, has_non_ascii).
fn simple_host<T: Unit, S: Sink>(host: &[T], ctx: &HostCtx<'_>, out: &mut S) -> (bool, bool) {
    let mut has_non_ascii = false;
    let mut success = true;
    let mut i = 0;
    while i < host.len() {
        let mut source = host[i].get();
        if source == b'%' as u32 {
            match decode_escaped(host, &mut i) {
                Some(v) => source = v as u32,
                None => {
                    out.push_escaped(b'%');
                    success = false;
                    i += 1;
                    continue;
                }
            }
        }
        if source < 0x80 {
            let replacement = HOST_LOOKUP[source as usize];
            if replacement == 0 {
                out.push_escaped(source as u8);
                success = false;
            } else if replacement == ESC {
                out.push_escaped(source as u8);
                if source == b' ' as u32
                    && ctx.features.disallow_space_in_host
                    && ctx.mode != CanonMode::File
                {
                    success = false;
                }
            } else {
                out.push_unit(replacement as u32);
            }
        } else {
            out.push_unit(source);
            has_non_ascii = true;
        }
        i += 1;
    }
    (success, has_non_ascii)
}

/// `DoIdnHost()`.
fn idn_host(host: &[u16], ctx: &mut HostCtx<'_>, out: &mut Out<'_>) -> bool {
    let original_len = out.len();
    let mut url_escaped = Vec::with_capacity(host.len() * 3);
    simple_host(host, ctx, &mut url_escaped);
    if url_escaped.len() > MAX_HOST_BUFFER_LENGTH {
        append_invalid_narrow_string(host, out);
        return false;
    }
    let mut wide = Vec::with_capacity(url_escaped.len() + 16);
    if !(ctx.idn_to_ascii)(&url_escaped, &mut wide) {
        append_invalid_narrow_string(host, out);
        return false;
    }
    let (success, has_non_ascii) = simple_host(&wide, ctx, out);
    if has_non_ascii {
        out.set_len(original_len);
        append_invalid_narrow_string(&wide, out);
        return false;
    }
    success
}

/// 8-bit `DoComplexHost()`.
/// (`has_non_ascii` is unused, as in the C++: with escapes, it is recomputed
/// after unescaping; without, the caller only gets here for non-ASCII.)
fn complex_host8(
    host: &[u8],
    _has_non_ascii: bool,
    has_escaped: bool,
    ctx: &mut HostCtx<'_>,
    out: &mut Out<'_>,
) -> bool {
    let begin = out.len();
    let mut are_all_escaped_valid = true;
    let unescaped;
    let utf8_source: &[u8] = if has_escaped {
        let (ok, has_non_ascii) = simple_host(host, ctx, out);
        are_all_escaped_valid = ok;
        if !has_non_ascii {
            return are_all_escaped_valid;
        }
        unescaped = out.view(begin).to_vec();
        &unescaped
    } else {
        host
    };
    let mut utf16 = Vec::with_capacity(utf8_source.len());
    if !convert_utf8_to_utf16(utf8_source, &mut utf16) {
        out.set_len(begin);
        append_invalid_narrow_string(utf8_source, out);
        return false;
    }
    out.set_len(begin);
    idn_host(&utf16, ctx, out) && are_all_escaped_valid
}

/// 16-bit `DoComplexHost()`.
fn complex_host16(
    host: &[u16],
    has_non_ascii: bool,
    has_escaped: bool,
    ctx: &mut HostCtx<'_>,
    out: &mut Out<'_>,
) -> bool {
    if has_escaped {
        let mut utf8 = vec![0u8; host.len() * 3];
        let mut tmp = Out::new(&mut utf8, 0);
        let ok = convert_utf16_to_utf8(host, &mut tmp);
        let n = tmp.finish();
        if !ok {
            append_invalid_narrow_string(host, out);
            return false;
        }
        utf8.truncate(n);
        return complex_host8(&utf8, has_non_ascii, has_escaped, ctx, out);
    }
    idn_host(host, ctx, out)
}

/// `DoHostSubstring()`.
pub fn canonicalize_host_substring<T: Unit>(
    host: &[T],
    ctx: &mut HostCtx<'_>,
    out: &mut Out<'_>,
) -> bool {
    let has_non_ascii = host.iter().any(|c| c.get() >= 0x80);
    let has_escaped = host.iter().any(|c| c.get() == b'%' as u32);
    if has_non_ascii || has_escaped {
        return T::complex_host(host, has_non_ascii, has_escaped, ctx, out);
    }
    simple_host(host, ctx, out).0
}

/// `DoOpaqueHost()`.
fn opaque_host<T: Unit>(host: &[T], out: &mut Out<'_>) -> bool {
    let mut i = 0;
    while i < host.len() {
        let c = host[i].get();
        if c != 0x5B && c != 0x5D && c != 0x3A && is_forbidden_host_code_point(c) {
            return false;
        }
        if !(0x20..=0x7E).contains(&c) {
            append_utf8_escaped_char(host, &mut i, out);
        } else {
            out.push(c as u8);
        }
        i += 1;
    }
    true
}

/// `DoHost()` for a non-empty host. Fills in `info` exactly as the C++ does.
pub fn canonicalize_host<T: Unit>(
    host: &[T],
    ctx: &mut HostCtx<'_>,
    out: &mut Out<'_>,
    info: &mut HostInfo,
) {
    let begin = out.len();
    let success = if ctx.mode.is_special_or_file() {
        canonicalize_host_substring(host, ctx, out)
    } else {
        opaque_host(host, out)
    };
    if success {
        let mut ip_buf = [0u8; 64];
        let mut ip = Out::new(&mut ip_buf, 0);
        let written: &[u8] = out.view(begin);
        if ctx.mode.is_special_or_file() {
            canonicalize_ip_address(written, &mut ip, info);
        } else {
            canonicalize_ipv6_address(written, &mut ip, info);
        }
        if info.is_ip_address() {
            let n = ip.finish();
            out.set_len(begin);
            out.extend(&ip_buf[..n]);
        }
    } else {
        info.family = Family::Broken;
    }
    info.out_host_begin = begin as i32;
    info.out_host_len = (out.len() - begin) as i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(f: impl FnOnce(&mut Out<'_>)) -> String {
        let mut buf = vec![0u8; 4096];
        let mut out = Out::new(&mut buf, 0);
        f(&mut out);
        let n = out.finish();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn path(s: &str) -> String {
        run(|o| {
            canonicalize_path(s.as_bytes(), CanonMode::Special, Features::default(), o);
        })
    }

    #[test]
    fn paths() {
        assert_eq!(path(""), "/");
        assert_eq!(path("/a/b/../c"), "/a/c");
        assert_eq!(path("/a/./b/"), "/a/b/");
        assert_eq!(path("/../../x"), "/x");
        assert_eq!(path("/a/%2e%2E/b"), "/b");
        assert_eq!(path("a\\b"), "/a/b");
        assert_eq!(path("/a b<>\"#?{}|^`"), "/a%20b%3C%3E%22%23%3F%7B%7D%7C%5E%60");
        assert_eq!(path("/%41%zz%"), "/%41%zz%");
        assert_eq!(path("/\u{e9}"), "/%C3%A9");
        assert_eq!(path("/a/.."), "/");
        assert_eq!(path("/a/b/.x/..y"), "/a/b/.x/..y");
        let wide = w("/\u{e9}/\u{1F600}/../x");
        assert_eq!(
            run(|o| {
                canonicalize_path(&wide, CanonMode::Special, Features::default(), o);
            }),
            "/%C3%A9/x"
        );
        let lone = [b'/' as u16, 0xD800];
        assert_eq!(
            run(|o| {
                assert!(!canonicalize_path(&lone, CanonMode::Special, Features::default(), o));
            }),
            "/%EF%BF%BD"
        );
        assert_eq!(
            run(|o| {
                canonicalize_path(b"a\\b", CanonMode::NonSpecial, Features::default(), o);
            }),
            "/a\\b"
        );
        let f = Features { preserve_percent_encoded_dot_in_path: true, ..Default::default() };
        assert_eq!(
            run(|o| {
                canonicalize_path(b"/a%2Eb", CanonMode::Special, f, o);
            }),
            "/a%2Eb"
        );
    }

    #[test]
    fn query_ref_scheme_userinfo() {
        assert_eq!(
            run(|o| append_string_of_type(b"a=b c&d='<>'", CHAR_QUERY, o)),
            "a=b%20c&d=%27%3C%3E%27"
        );
        let long = "x".repeat(70) + " ";
        assert_eq!(
            run(|o| append_string_of_type(long.as_bytes(), CHAR_QUERY, o)),
            "x".repeat(70) + "%20"
        );
        assert_eq!(run(|o| append_string_of_type(b"\xff", CHAR_QUERY, o)), "%EF%BF%BD");
        assert_eq!(run(|o| append_string_of_type(b"us:er@", CHAR_USERINFO, o)), "us%3Aer%40");
        assert_eq!(run(|o| canonicalize_ref(b"a b`\x7f", o)), "a%20b%60%7F");
        assert_eq!(run(|o| assert!(canonicalize_scheme(b"HTTP", o))), "http:");
        assert_eq!(run(|o| assert!(!canonicalize_scheme(b"1a%b\xc3\xa9", o))), "%31a%b%C3%A9:");
        assert_eq!(run(|o| assert!(!canonicalize_scheme(b"", o))), ":");
    }

    #[test]
    fn ports() {
        assert_eq!(parse_port(b""), PORT_UNSPECIFIED);
        assert_eq!(parse_port(b"000"), 0);
        assert_eq!(parse_port(b"0080"), 80);
        assert_eq!(parse_port(b"65536"), PORT_INVALID);
        assert_eq!(parse_port(b"123456"), PORT_INVALID);
        assert_eq!(parse_port(b"8a"), PORT_INVALID);
        assert_eq!(
            run(|o| assert!(matches!(canonicalize_port(b"80", 80, o), PortOutcome::Omitted))),
            ""
        );
        assert_eq!(
            run(|o| {
                canonicalize_port(b"0081", 80, o);
            }),
            ":81"
        );
        assert_eq!(
            run(|o| {
                canonicalize_port(b"8 a", 80, o);
            }),
            ":8%20a"
        );
    }

    #[test]
    fn utf8_decoding_matches_icu() {
        // Maximal subparts: E0 80 is one bad unit, then 80 alone.
        let s = b"\xe0\x80\x80";
        let mut i = 0;
        assert_eq!(u8::read_char_lossy(s, &mut i), (REPLACEMENT_CHARACTER, false));
        assert_eq!(i, 0);
        let s = b"\xf0\x9f\x98";
        let mut i = 0;
        assert_eq!(u8::read_char_lossy(s, &mut i), (REPLACEMENT_CHARACTER, false));
        assert_eq!(i, 2);
        let s = "\u{1F600}".as_bytes();
        let mut i = 0;
        assert_eq!(u8::read_char_lossy(s, &mut i), (0x1F600, true));
        assert_eq!(i, 3);
        let s = b"\xed\xa0\x80"; // Surrogate.
        let mut i = 0;
        assert_eq!(u8::read_char_lossy(s, &mut i).1, false);
        assert_eq!(i, 0);
    }

    fn ip(s: &str) -> (String, Family) {
        let mut info = HostInfo::default();
        let out = run(|o| canonicalize_ip_address(s.as_bytes(), o, &mut info));
        (out, info.family)
    }

    #[test]
    fn ip_addresses() {
        assert_eq!(ip("192.168.0.1"), ("192.168.0.1".into(), Family::Ipv4));
        assert_eq!(ip("0x7f.1"), ("127.0.0.1".into(), Family::Ipv4));
        assert_eq!(ip("017700000001"), ("127.0.0.1".into(), Family::Ipv4));
        assert_eq!(ip("4294967295"), ("255.255.255.255".into(), Family::Ipv4));
        assert_eq!(ip("4294967296").1, Family::Broken);
        assert_eq!(ip("09").1, Family::Broken);
        assert_eq!(ip("1.2.3.4.5").1, Family::Broken);
        assert_eq!(ip("example.com").1, Family::Neutral);
        assert_eq!(ip("[::1]"), ("[::1]".into(), Family::Ipv6));
        assert_eq!(ip("[0:0:0:0:0:0:0:0]"), ("[::]".into(), Family::Ipv6));
        assert_eq!(ip("[1:0:0:2:0:0:0:3]"), ("[1:0:0:2::3]".into(), Family::Ipv6));
        assert_eq!(ip("[1:0:2:3:4:5:6:7]"), ("[1:0:2:3:4:5:6:7]".into(), Family::Ipv6));
        assert_eq!(ip("[::ffff:1.2.3.4]"), ("[::ffff:102:304]".into(), Family::Ipv6));
        assert_eq!(ip("[::1.2.3]").1, Family::Broken);
        assert_eq!(ip("[ABCD::]"), ("[abcd::]".into(), Family::Ipv6));
    }

    fn host(s: &str, mode: CanonMode) -> (String, Family, bool) {
        let mut idn = |src: &[u16], out: &mut Vec<u16>| {
            // Stand-in for ICU: lowercase ASCII, map 'é' to a fake punycode.
            for &c in src {
                if c == 0xE9 {
                    out.extend("xn--9ca".encode_utf16());
                } else if c < 0x80 {
                    out.push((c as u8).to_ascii_lowercase() as u16);
                } else {
                    return false;
                }
            }
            true
        };
        let mut ctx = HostCtx { mode, features: Features::default(), idn_to_ascii: &mut idn };
        let mut info = HostInfo::default();
        let out = run(|o| canonicalize_host(s.as_bytes(), &mut ctx, o, &mut info));
        (out, info.family, info.family != Family::Broken)
    }

    #[test]
    fn hosts() {
        assert_eq!(
            host("ExAmple.COM", CanonMode::Special),
            ("example.com".into(), Family::Neutral, true)
        );
        assert_eq!(host("a b", CanonMode::Special), ("a%20b".into(), Family::Neutral, true));
        assert_eq!(host("a<b", CanonMode::Special), ("a%3Cb".into(), Family::Broken, false));
        assert_eq!(host("%41.com", CanonMode::Special), ("a.com".into(), Family::Neutral, true));
        assert_eq!(
            host("\u{e9}.com", CanonMode::Special),
            ("xn--9ca.com".into(), Family::Neutral, true)
        );
        assert_eq!(
            host("%C3%A9.com", CanonMode::Special),
            ("xn--9ca.com".into(), Family::Neutral, true)
        );
        assert_eq!(host("%zz", CanonMode::Special), ("%25zz".into(), Family::Broken, false));
        assert_eq!(host("0x7f.1", CanonMode::Special), ("127.0.0.1".into(), Family::Ipv4, true));
        assert_eq!(host("\u{3b1}", CanonMode::Special), ("%CE%B1".into(), Family::Broken, false));
        assert_eq!(
            host("Ab\u{e9}", CanonMode::NonSpecial),
            ("Ab%C3%A9".into(), Family::Neutral, true)
        );
        assert_eq!(host("a b", CanonMode::NonSpecial), ("a".into(), Family::Broken, false));
        assert_eq!(host("[::1]", CanonMode::NonSpecial), ("[::1]".into(), Family::Ipv6, true));
    }

    #[test]
    fn overflow_reports_needed_size() {
        let mut buf = [0u8; 4];
        let mut out = Out::new(&mut buf, 0);
        append_string_of_type(b"a b c", CHAR_QUERY, &mut out);
        assert_eq!(out.finish(), 9);
    }

    #[test]
    fn whitespace() {
        let mut out = [0u8; 32];
        let mut dangling = false;
        assert!(matches!(
            remove_url_whitespace(b"http://a", &mut out, &mut dangling),
            Whitespace::Unchanged
        ));
        assert!(matches!(
            remove_url_whitespace(b"\n\tdata:x\ny", &mut out, &mut dangling),
            Whitespace::TrimmedFrom(2)
        ));
        match remove_url_whitespace(b"ht\ntp://<a", &mut out, &mut dangling) {
            Whitespace::Removed(n) => assert_eq!(&out[..n], b"http://<a"),
            _ => panic!(),
        }
        assert!(dangling);
    }
}
