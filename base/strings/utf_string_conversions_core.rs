// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure Rust implementation of `base/strings/utf_string_conversions.h` and
//! `base/strings/utf_offset_string_conversions.h`.
//!
//! Nothing here allocates. Every conversion comes in two halves: a `*_len`
//! function that returns the exact output length (and whether the converter
//! can take its fast path), and a converter that fills a buffer of exactly
//! that length. That lets C++ allocate the output string
//! once, at its final size, instead of allocating for the worst case (3x for
//! UTF-16 to UTF-8) and shrinking afterwards.
//!
//! Invalid input is replaced with U+FFFD, one per "maximal subpart" of an
//! ill-formed UTF-8 sequence (this is what ICU's `U8_NEXT` does, and what
//! `core::str::Utf8Chunks` does), one per unpaired UTF-16 surrogate, and one
//! per UTF-32 value that is not a Unicode scalar value. Converters return
//! `false` if any replacement was made.
//!
//! "UTF-32" here is `wchar_t` on platforms where it is 32 bits wide. Values
//! are read as `u32`, so a negative `wchar_t` is out of range and replaced.

const REPLACEMENT: u32 = 0xFFFD;
const WORD: usize = core::mem::size_of::<usize>();
const HIGH_BITS: usize = usize::from_ne_bytes([0x80; WORD]);

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Length of the ASCII prefix of `src`, a word at a time.
#[inline]
fn ascii_prefix_len(src: &[u8]) -> usize {
    let mut i = 0;
    while i + WORD <= src.len() {
        let word = usize::from_ne_bytes(src[i..i + WORD].try_into().unwrap());
        if word & HIGH_BITS != 0 {
            break;
        }
        i += WORD;
    }
    while i < src.len() && src[i] < 0x80 {
        i += 1;
    }
    i
}

/// Length of the ASCII prefix of `src`, eight code units at a time.
#[inline]
fn ascii_prefix_len16(src: &[u16]) -> usize {
    let mut i = 0;
    while i + 8 <= src.len() {
        let mut bits = 0u16;
        for &u in &src[i..i + 8] {
            bits |= u;
        }
        if bits >= 0x80 {
            break;
        }
        i += 8;
    }
    while i < src.len() && src[i] < 0x80 {
        i += 1;
    }
    i
}

#[inline]
fn is_scalar_value(c: u32) -> bool {
    c < 0xD800 || (0xE000..=0x10FFFF).contains(&c)
}

#[inline]
fn is_lead(u: u16) -> bool {
    u & 0xFC00 == 0xD800
}

#[inline]
fn is_trail(u: u16) -> bool {
    u & 0xFC00 == 0xDC00
}

#[inline]
fn is_surrogate(u: u16) -> bool {
    u & 0xF800 == 0xD800
}

#[inline]
fn supplementary(lead: u16, trail: u16) -> u32 {
    ((lead as u32) << 10) + (trail as u32) - ((0xD800 << 10) + 0xDC00 - 0x10000)
}

/// Writes the scalar value `c` at `dst[*pos..]` and advances `*pos`.
#[inline]
fn put_utf8(dst: &mut [u8], pos: &mut usize, c: u32) -> usize {
    let p = *pos;
    let n = if c < 0x80 {
        dst[p] = c as u8;
        1
    } else if c < 0x800 {
        dst[p] = 0xC0 | (c >> 6) as u8;
        dst[p + 1] = 0x80 | (c & 0x3F) as u8;
        2
    } else if c < 0x10000 {
        dst[p] = 0xE0 | (c >> 12) as u8;
        dst[p + 1] = 0x80 | ((c >> 6) & 0x3F) as u8;
        dst[p + 2] = 0x80 | (c & 0x3F) as u8;
        3
    } else {
        dst[p] = 0xF0 | (c >> 18) as u8;
        dst[p + 1] = 0x80 | ((c >> 12) & 0x3F) as u8;
        dst[p + 2] = 0x80 | ((c >> 6) & 0x3F) as u8;
        dst[p + 3] = 0x80 | (c & 0x3F) as u8;
        4
    };
    *pos = p + n;
    n
}

/// Writes the scalar value `c` at `dst[*pos..]` and advances `*pos`.
#[inline]
fn put_utf16(dst: &mut [u16], pos: &mut usize, c: u32) -> usize {
    let p = *pos;
    if c < 0x10000 {
        dst[p] = c as u16;
        *pos = p + 1;
        1
    } else {
        dst[p] = (0xD7C0 + (c >> 10)) as u16;
        dst[p + 1] = (0xDC00 | (c & 0x3FF)) as u16;
        *pos = p + 2;
        2
    }
}

/// One step of UTF-16 decoding at `src[i]`: returns the scalar value (or
/// U+FFFD for an unpaired surrogate), the number of units read, and whether
/// the input was valid.
#[inline]
fn decode_utf16_at(src: &[u16], i: usize) -> (u32, usize, bool) {
    let u = src[i];
    if !is_surrogate(u) {
        (u as u32, 1, true)
    } else if is_lead(u) && i + 1 < src.len() && is_trail(src[i + 1]) {
        (supplementary(u, src[i + 1]), 2, true)
    } else {
        (REPLACEMENT, 1, false)
    }
}

// ---------------------------------------------------------------------------
// Fast paths
// ---------------------------------------------------------------------------
//
// Each `*_len` function also reports, through `fast`, whether the input is
// simple enough for the matching converter to skip validation: valid UTF-8,
// UTF-16 without any surrogates, or UTF-32 with only scalar values. Callers
// pass the flag back unchanged. A wrong `true` cannot cause undefined
// behavior (everything here is safe Rust), only wrong output or a panic.

/// Copies ASCII bytes into wider code units.
#[inline]
fn widen<T: From<u8> + Copy>(src: &[u8], dst: &mut [T]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d = T::from(s);
    }
}

// ---------------------------------------------------------------------------
// UTF-8 -> UTF-16 / UTF-32
// ---------------------------------------------------------------------------
//
// UTF-8 input is decoded in a single validating pass into a buffer of the
// worst-case size (one output unit per input byte), and C++ trims the string
// afterwards. Finding the exact length first would need a second full
// validation pass, which costs more than it saves.

/// Result of decoding one non-ASCII sequence at the start of a slice.
enum Utf8Step {
    /// A scalar value and the number of bytes it used.
    Char(u32, usize),
    /// An ill-formed maximal subpart of this many bytes (1 to 3).
    Invalid(usize),
}

/// Decodes the sequence at `s[0]`, which must be a non-ASCII byte. Ill-formed
/// input is reported as one maximal subpart, as ICU's `U8_NEXT` and
/// `core::str::Utf8Chunks` do.
#[inline]
fn decode_utf8_step(s: &[u8]) -> Utf8Step {
    #[inline]
    fn trail(s: &[u8], i: usize) -> Option<u32> {
        match s.get(i) {
            Some(&b) if b & 0xC0 == 0x80 => Some((b & 0x3F) as u32),
            _ => None,
        }
    }
    let b0 = s[0];
    match b0 {
        0xC2..=0xDF => match trail(s, 1) {
            Some(t1) => Utf8Step::Char(((b0 as u32 & 0x1F) << 6) | t1, 2),
            None => Utf8Step::Invalid(1),
        },
        0xE0..=0xEF => {
            // The second byte's range excludes overlong forms and surrogates.
            let second_ok = match (b0, s.get(1)) {
                (0xE0, Some(&b)) => (0xA0..=0xBF).contains(&b),
                (0xED, Some(&b)) => (0x80..=0x9F).contains(&b),
                (_, Some(&b)) => b & 0xC0 == 0x80,
                (_, None) => false,
            };
            if !second_ok {
                return Utf8Step::Invalid(1);
            }
            match trail(s, 2) {
                Some(t2) => {
                    Utf8Step::Char(((b0 as u32 & 0x0F) << 12) | ((s[1] as u32 & 0x3F) << 6) | t2, 3)
                }
                None => Utf8Step::Invalid(2),
            }
        }
        0xF0..=0xF4 => {
            // The second byte's range excludes overlong forms and values
            // above U+10FFFF.
            let second_ok = match (b0, s.get(1)) {
                (0xF0, Some(&b)) => (0x90..=0xBF).contains(&b),
                (0xF4, Some(&b)) => (0x80..=0x8F).contains(&b),
                (_, Some(&b)) => b & 0xC0 == 0x80,
                (_, None) => false,
            };
            if !second_ok {
                return Utf8Step::Invalid(1);
            }
            let Some(t2) = trail(s, 2) else {
                return Utf8Step::Invalid(2);
            };
            let Some(t3) = trail(s, 3) else {
                return Utf8Step::Invalid(3);
            };
            Utf8Step::Char(
                ((b0 as u32 & 0x07) << 18) | ((s[1] as u32 & 0x3F) << 12) | (t2 << 6) | t3,
                4,
            )
        }
        // Stray trail bytes, C0/C1 (always overlong) and F5..FF.
        _ => Utf8Step::Invalid(1),
    }
}

/// An output code unit type that UTF-8 can be decoded into.
trait DecodeTarget: From<u8> + Copy {
    /// Writes `c` at `dst[*o..]` and advances `*o`. Returns units written.
    fn put(dst: &mut [Self], o: &mut usize, c: u32) -> usize;
}

impl DecodeTarget for u16 {
    #[inline]
    fn put(dst: &mut [u16], o: &mut usize, c: u32) -> usize {
        put_utf16(dst, o, c)
    }
}

impl DecodeTarget for u32 {
    #[inline]
    fn put(dst: &mut [u32], o: &mut usize, c: u32) -> usize {
        dst[*o] = c;
        *o += 1;
        1
    }
}

/// Decodes `src` into `dst`, which must be at least `src.len()` long.
/// Returns the number of units written and whether the input was valid.
/// `on_change(offset, original_length, output_length)` is called for every
/// character whose length changes, in order.
#[inline]
fn decode_utf8<T: DecodeTarget>(
    src: &[u8],
    dst: &mut [T],
    mut on_change: impl FnMut(usize, usize, usize),
) -> (usize, bool) {
    let mut i = 0;
    let mut o = 0;
    let mut ok = true;
    while i < src.len() {
        let ascii = ascii_prefix_len(&src[i..]);
        widen(&src[i..i + ascii], &mut dst[o..o + ascii]);
        i += ascii;
        o += ascii;
        while i < src.len() && src[i] >= 0x80 {
            let (read, written) = match decode_utf8_step(&src[i..]) {
                Utf8Step::Char(c, len) => (len, T::put(dst, &mut o, c)),
                Utf8Step::Invalid(len) => {
                    ok = false;
                    (len, T::put(dst, &mut o, REPLACEMENT))
                }
            };
            if read != written {
                on_change(i, read, written);
            }
            i += read;
        }
    }
    (o, ok)
}

/// Converts `src` into `dst`, which must be at least `src.len()` long, and
/// returns the number of code units written. Sets `ok` to false if any input
/// was replaced with U+FFFD.
pub fn utf8_to_utf16(src: &[u8], dst: &mut [u16], ok: &mut bool) -> usize {
    let (n, valid) = decode_utf8(src, dst, |_, _, _| {});
    *ok = valid;
    n
}

/// Converts `src` into `dst`, which must be at least `src.len()` long, and
/// returns the number of code points written. Sets `ok` to false if any input
/// was replaced with U+FFFD.
pub fn utf8_to_utf32(src: &[u8], dst: &mut [u32], ok: &mut bool) -> usize {
    let (n, valid) = decode_utf8(src, dst, |_, _, _| {});
    *ok = valid;
    n
}

// ---------------------------------------------------------------------------
// UTF-16 / UTF-32 -> UTF-8
// ---------------------------------------------------------------------------
//
// Like UTF-8 decoding, encoding is a single pass into a buffer of the
// worst-case size that C++ trims afterwards. The bound is exact for an
// all-ASCII string, the most common case.

/// Upper bound on the bytes `utf16_to_utf8` writes for `src`: one per
/// leading ASCII unit, three per unit after that.
pub fn utf16_to_utf8_bound(src: &[u16]) -> usize {
    let ascii = ascii_prefix_len16(src);
    ascii + 3 * (src.len() - ascii)
}

/// Converts `src` into `dst`, which must be at least
/// `utf16_to_utf8_bound(src)` long, and returns the number of bytes written.
/// Sets `ok` to false if any input was replaced with U+FFFD.
pub fn utf16_to_utf8(src: &[u16], dst: &mut [u8], ok: &mut bool) -> usize {
    let mut valid = true;
    let mut i = 0;
    let mut o = 0;
    while i < src.len() {
        let ascii = ascii_prefix_len16(&src[i..]);
        for (d, &u) in dst[o..o + ascii].iter_mut().zip(&src[i..i + ascii]) {
            *d = u as u8;
        }
        i += ascii;
        o += ascii;
        while let Some(&u) = src.get(i) {
            if u < 0x80 {
                break;
            } else if u < 0x800 {
                let d = &mut dst[o..o + 2];
                d[0] = 0xC0 | (u >> 6) as u8;
                d[1] = 0x80 | (u & 0x3F) as u8;
                o += 2;
                i += 1;
            } else if !is_surrogate(u) {
                let d = &mut dst[o..o + 3];
                d[0] = 0xE0 | (u >> 12) as u8;
                d[1] = 0x80 | ((u >> 6) & 0x3F) as u8;
                d[2] = 0x80 | (u & 0x3F) as u8;
                o += 3;
                i += 1;
            } else {
                let (c, len, v) = decode_utf16_at(src, i);
                valid &= v;
                put_utf8(dst, &mut o, c);
                i += len;
            }
        }
    }
    *ok = valid;
    o
}

/// Upper bound on the bytes `utf32_to_utf8` writes for `src`: one per
/// leading ASCII value, four per value after that.
pub fn utf32_to_utf8_bound(src: &[u32]) -> usize {
    let ascii = src.iter().position(|&c| c >= 0x80).unwrap_or(src.len());
    ascii + 4 * (src.len() - ascii)
}

/// Converts `src` into `dst`, which must be at least
/// `utf32_to_utf8_bound(src)` long, and returns the number of bytes written.
/// Sets `ok` to false if any input was replaced with U+FFFD.
pub fn utf32_to_utf8(src: &[u32], dst: &mut [u8], ok: &mut bool) -> usize {
    let mut valid = true;
    let mut i = 0;
    let mut o = 0;
    while i < src.len() {
        // Narrow ASCII runs eight values at a time.
        while i + 8 <= src.len() && src[i..i + 8].iter().fold(0, |a, &c| a | c) < 0x80 {
            for (d, &c) in dst[o..o + 8].iter_mut().zip(&src[i..i + 8]) {
                *d = c as u8;
            }
            i += 8;
            o += 8;
        }
        // Then one value at a time, until the next ASCII value after a
        // non-ASCII one.
        while let Some(&c) = src.get(i) {
            i += 1;
            if c < 0x80 {
                dst[o] = c as u8;
                o += 1;
                if src.get(i).is_some_and(|&n| n < 0x80) {
                    break;
                }
            } else {
                valid &= is_scalar_value(c);
                put_utf8(dst, &mut o, scalar_or_replacement(c));
            }
        }
    }
    *ok = valid;
    o
}

// ---------------------------------------------------------------------------
// UTF-32 -> UTF-8 / UTF-16
// ---------------------------------------------------------------------------

#[inline]
fn scalar_or_replacement(c: u32) -> u32 {
    if is_scalar_value(c) {
        c
    } else {
        REPLACEMENT
    }
}

/// Exact number of UTF-16 code units `utf32_to_utf16` writes for `src`.
pub fn utf32_to_utf16_len(src: &[u32], fast: &mut bool) -> usize {
    let mut len = 0usize;
    let mut all_bmp = true;
    for &c in src {
        let supplementary = is_scalar_value(c) && c >= 0x10000;
        len += 1 + supplementary as usize;
        all_bmp &= c < 0xD800 || (0xE000..0x10000).contains(&c);
    }
    *fast = all_bmp;
    len
}

/// Converts `src` into `dst`, which must be exactly `utf32_to_utf16_len(src)`
/// long. Returns false if any input was replaced with U+FFFD.
pub fn utf32_to_utf16(src: &[u32], fast: bool, dst: &mut [u16]) -> bool {
    if fast {
        // Every value is a BMP scalar value: a narrowing copy.
        for (d, &s) in dst.iter_mut().zip(src) {
            *d = s as u16;
        }
        return true;
    }
    let mut pos = 0;
    let mut ok = true;
    for &c in src {
        ok &= is_scalar_value(c);
        put_utf16(dst, &mut pos, scalar_or_replacement(c));
    }
    debug_assert_eq!(pos, dst.len());
    ok
}

// ---------------------------------------------------------------------------
// UTF-16 -> UTF-32
// ---------------------------------------------------------------------------

/// Exact number of code points `utf16_to_utf32` writes for `src`.
pub fn utf16_to_utf32_len(src: &[u16], fast: &mut bool) -> usize {
    let surrogates = src.iter().any(|&u| is_surrogate(u));
    *fast = !surrogates;
    if !surrogates {
        return src.len();
    }
    let mut n = 0;
    let mut i = 0;
    while i < src.len() {
        i += decode_utf16_at(src, i).1;
        n += 1;
    }
    n
}

/// Converts `src` into `dst`, which must be exactly `utf16_to_utf32_len(src)`
/// long. Returns false if any input was replaced with U+FFFD.
pub fn utf16_to_utf32(src: &[u16], fast: bool, dst: &mut [u32]) -> bool {
    if fast {
        // No surrogates: a widening copy.
        for (d, &s) in dst.iter_mut().zip(src) {
            *d = s as u32;
        }
        return true;
    }
    let mut ok = true;
    let mut i = 0;
    for d in dst.iter_mut() {
        let (c, len, valid) = decode_utf16_at(src, i);
        ok &= valid;
        *d = c;
        i += len;
    }
    debug_assert_eq!(i, src.len());
    ok
}

// ---------------------------------------------------------------------------
// Conversions that record offset adjustments
// ---------------------------------------------------------------------------
//
// An adjustment is three `usize`s, in the order of the C++ struct
// `OffsetAdjuster::Adjustment`: original_offset, original_length,
// output_length. One is recorded for every character whose length in code
// units changes, in increasing offset order.

/// Number of adjustments `utf8_to_utf16_with_adjustments` records for `src`.
pub fn utf8_to_utf16_adjustment_count(src: &[u8]) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < src.len() {
        i += ascii_prefix_len(&src[i..]);
        while i < src.len() && src[i] >= 0x80 {
            // Every non-ASCII character changes length (2 to 4 bytes become 1
            // or 2 code units); so does an ill-formed subpart of 2 or 3 bytes.
            i += match decode_utf8_step(&src[i..]) {
                Utf8Step::Char(_, len) => {
                    count += 1;
                    len
                }
                Utf8Step::Invalid(len) => {
                    count += (len > 1) as usize;
                    len
                }
            };
        }
    }
    count
}

/// Like `utf8_to_utf16`, and also writes the adjustments into `adjustments`,
/// which must hold exactly 3 times `utf8_to_utf16_adjustment_count(src)`.
pub fn utf8_to_utf16_with_adjustments(
    src: &[u8],
    dst: &mut [u16],
    adjustments: &mut [usize],
    ok: &mut bool,
) -> usize {
    let mut adj = 0;
    let (n, valid) = decode_utf8(src, dst, |offset, original_length, output_length| {
        adjustments[adj..adj + 3].copy_from_slice(&[offset, original_length, output_length]);
        adj += 3;
    });
    debug_assert_eq!(adj, adjustments.len());
    *ok = valid;
    n
}

/// Returns `(utf16_to_utf8_len(src), number of adjustments)`.
pub fn utf16_to_utf8_len_with_adjustments(src: &[u16]) -> (usize, usize) {
    let mut len = 0;
    let mut adjustments = 0;
    let mut i = 0;
    while i < src.len() {
        let u = src[i];
        if u < 0x80 {
            len += 1;
        } else {
            adjustments += 1;
            if u < 0x800 {
                len += 2;
            } else if is_lead(u) && i + 1 < src.len() && is_trail(src[i + 1]) {
                len += 4;
                i += 1;
            } else {
                len += 3;
            }
        }
        i += 1;
    }
    (len, adjustments)
}

/// Like `utf16_to_utf8`, and also writes the adjustments into `adjustments`,
/// which must hold exactly 3 times the count from
/// `utf16_to_utf8_len_with_adjustments`.
pub fn utf16_to_utf8_with_adjustments(
    src: &[u16],
    dst: &mut [u8],
    adjustments: &mut [usize],
) -> bool {
    let mut pos = 0;
    let mut adj = 0;
    let mut ok = true;
    let mut i = 0;
    while i < src.len() {
        let ascii = ascii_prefix_len16(&src[i..]);
        for (d, &s) in dst[pos..pos + ascii].iter_mut().zip(&src[i..i + ascii]) {
            *d = s as u8;
        }
        i += ascii;
        pos += ascii;
        while i < src.len() && src[i] >= 0x80 {
            let (c, len, valid) = decode_utf16_at(src, i);
            ok &= valid;
            let written = put_utf8(dst, &mut pos, c);
            adjustments[adj] = i;
            adjustments[adj + 1] = len;
            adjustments[adj + 2] = written;
            adj += 3;
            i += len;
        }
    }
    debug_assert_eq!(pos, dst.len());
    debug_assert_eq!(adj, adjustments.len());
    ok
}

// ---------------------------------------------------------------------------
// OffsetAdjuster
// ---------------------------------------------------------------------------
//
// These keep the exact arithmetic of the C++ version, including wrapping on
// overflow, so that results match for any input, sorted or not.

pub const NPOS: usize = usize::MAX;

#[inline]
fn triples(adjustments: &[usize]) -> impl Iterator<Item = (usize, usize, usize)> + '_ {
    debug_assert_eq!(adjustments.len() % 3, 0);
    adjustments.chunks_exact(3).map(|a| (a[0], a[1], a[2]))
}

/// `OffsetAdjuster::AdjustOffset`.
pub fn adjust_offset(adjustments: &[usize], offset: usize, limit: usize) -> usize {
    if offset == NPOS {
        return NPOS;
    }
    let mut original_lengths = 0usize;
    let mut output_lengths = 0usize;
    for (original_offset, original_length, output_length) in triples(adjustments) {
        if offset <= original_offset {
            break;
        }
        if offset < original_offset.wrapping_add(original_length) {
            return NPOS;
        }
        original_lengths = original_lengths.wrapping_add(original_length);
        output_lengths = output_lengths.wrapping_add(output_length);
    }
    let result = offset.wrapping_add(output_lengths.wrapping_sub(original_lengths));
    if result > limit {
        NPOS
    } else {
        result
    }
}

/// `OffsetAdjuster::AdjustOffsets`.
pub fn adjust_offsets(adjustments: &[usize], offsets: &mut [usize], limit: usize) {
    for offset in offsets {
        *offset = adjust_offset(adjustments, *offset, limit);
    }
}

/// `OffsetAdjuster::UnadjustOffset`.
pub fn unadjust_offset(adjustments: &[usize], offset: usize) -> usize {
    if offset == NPOS {
        return NPOS;
    }
    let mut original_lengths = 0usize;
    let mut output_lengths = 0usize;
    for (original_offset, original_length, output_length) in triples(adjustments) {
        if offset.wrapping_add(original_lengths).wrapping_sub(output_lengths) <= original_offset {
            break;
        }
        original_lengths = original_lengths.wrapping_add(original_length);
        output_lengths = output_lengths.wrapping_add(output_length);
        if offset.wrapping_add(original_lengths).wrapping_sub(output_lengths)
            < original_offset.wrapping_add(original_length)
        {
            return NPOS;
        }
    }
    offset.wrapping_add(original_lengths.wrapping_sub(output_lengths))
}

/// `OffsetAdjuster::UnadjustOffsets`.
pub fn unadjust_offsets(adjustments: &[usize], offsets: &mut [usize]) {
    if adjustments.is_empty() {
        return;
    }
    for offset in offsets {
        *offset = unadjust_offset(adjustments, *offset);
    }
}

/// `OffsetAdjuster::MergeSequentialAdjustments`. Writes the merged
/// adjustments into `out`, which must hold at least
/// `first.len() + adjusted.len()` values, and returns how many it wrote (a
/// multiple of 3).
pub fn merge_sequential_adjustments(
    first: &[usize],
    adjusted: &[usize],
    out: &mut [usize],
) -> usize {
    let first: &[[usize; 3]] = as_triples(first);
    let adjusted: &[[usize; 3]] = as_triples(adjusted);
    let mut n = 0;
    let mut push = |a: [usize; 3]| {
        out[n..n + 3].copy_from_slice(&a);
        n += 3;
    };
    let mut f = 0;
    let mut a = 0;
    // The adjustment at `a`, as modified so far by collapses from `first`.
    let mut current = adjusted.first().copied().unwrap_or_default();
    let mut shift = 0usize;
    let mut currently_collapsing = 0usize;
    while a < adjusted.len() {
        if f == first.len()
            || current[0].wrapping_add(shift).wrapping_add(current[1]) <= first[f][0]
        {
            current[0] = current[0].wrapping_add(shift);
            shift = shift.wrapping_add(currently_collapsing);
            currently_collapsing = 0;
            push(current);
            a += 1;
            if a < adjusted.len() {
                current = adjusted[a];
            }
        } else if current[0].wrapping_add(shift) > first[f][0] {
            debug_assert!(first[f][0].wrapping_add(first[f][2]) <= current[0].wrapping_add(shift));
            shift = shift.wrapping_add(first[f][1].wrapping_sub(first[f][2]));
            push(first[f]);
            f += 1;
        } else {
            debug_assert!(first[f][1] > first[f][2]);
            let collapse = first[f][1].wrapping_sub(first[f][2]);
            current[1] = current[1].wrapping_add(collapse);
            currently_collapsing = currently_collapsing.wrapping_add(collapse);
            f += 1;
        }
    }
    debug_assert_eq!(currently_collapsing, 0);
    for &rest in &first[f..] {
        push(rest);
    }
    n
}

#[inline]
fn as_triples(flat: &[usize]) -> &[[usize; 3]] {
    let (triples, rest) = flat.as_chunks::<3>();
    debug_assert!(rest.is_empty());
    triples
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn u8_to_16(s: &[u8]) -> (Vec<u16>, bool) {
        let mut v = vec![0; s.len()];
        let mut ok = false;
        let n = utf8_to_utf16(s, &mut v, &mut ok);
        v.truncate(n);
        (v, ok)
    }
    fn u16_to_8(s: &[u16]) -> (Vec<u8>, bool) {
        let mut v = vec![0; utf16_to_utf8_bound(s)];
        let mut ok = false;
        let n = utf16_to_utf8(s, &mut v, &mut ok);
        v.truncate(n);
        (v, ok)
    }
    fn u8_to_32(s: &[u8]) -> (Vec<u32>, bool) {
        let mut v = vec![0; s.len()];
        let mut ok = false;
        let n = utf8_to_utf32(s, &mut v, &mut ok);
        v.truncate(n);
        (v, ok)
    }
    fn u32_to_8(s: &[u32]) -> (Vec<u8>, bool) {
        let mut v = vec![0; utf32_to_utf8_bound(s)];
        let mut ok = false;
        let n = utf32_to_utf8(s, &mut v, &mut ok);
        v.truncate(n);
        (v, ok)
    }
    fn u16_to_32(s: &[u16]) -> (Vec<u32>, bool) {
        let mut fast = false;
        let mut v = vec![0; utf16_to_utf32_len(s, &mut fast)];
        let ok = utf16_to_utf32(s, fast, &mut v);
        // The slow path must agree with the fast one.
        let mut slow = vec![0; v.len()];
        assert_eq!(utf16_to_utf32(s, false, &mut slow), ok);
        assert_eq!(slow, v);
        (v, ok)
    }
    fn u32_to_16(s: &[u32]) -> (Vec<u16>, bool) {
        let mut fast = false;
        let mut v = vec![0; utf32_to_utf16_len(s, &mut fast)];
        let ok = utf32_to_utf16(s, fast, &mut v);
        // The slow path must agree with the fast one.
        let mut slow = vec![0; v.len()];
        assert_eq!(utf32_to_utf16(s, false, &mut slow), ok);
        assert_eq!(slow, v);
        (v, ok)
    }
    fn u8_to_16_adj(s: &[u8]) -> (Vec<u16>, Vec<usize>, bool) {
        let mut v = vec![0; s.len()];
        let mut a = vec![0; 3 * utf8_to_utf16_adjustment_count(s)];
        let mut ok = false;
        let n = utf8_to_utf16_with_adjustments(s, &mut v, &mut a, &mut ok);
        v.truncate(n);
        assert_eq!(u8_to_16(s), (v.clone(), ok));
        (v, a, ok)
    }
    fn u16_to_8_adj(s: &[u16]) -> (Vec<u8>, Vec<usize>, bool) {
        let (len, n) = utf16_to_utf8_len_with_adjustments(s);
        let mut v = vec![0; len];
        let mut a = vec![0; 3 * n];
        let ok = utf16_to_utf8_with_adjustments(s, &mut v, &mut a);
        (v, a, ok)
    }
    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn valid_round_trips() {
        for s in [
            "",
            "a",
            "hello world, this is long ascii text",
            "é",
            "日本語",
            "😀x",
            "aé日😀",
            "\u{10FFFF}\u{FFFF}",
        ] {
            assert_eq!(u8_to_16(s.as_bytes()), (w(s), true), "{s}");
            assert_eq!(u16_to_8(&w(s)), (s.as_bytes().to_vec(), true), "{s}");
            let cps: Vec<u32> = s.chars().map(|c| c as u32).collect();
            assert_eq!(u8_to_32(s.as_bytes()), (cps.clone(), true));
            assert_eq!(u32_to_8(&cps), (s.as_bytes().to_vec(), true));
            assert_eq!(u16_to_32(&w(s)), (cps.clone(), true));
            assert_eq!(u32_to_16(&cps), (w(s), true));
        }
    }

    #[test]
    fn invalid_utf8_matches_maximal_subparts() {
        // Examples from Unicode 15, Table 3-8 and the surrounding text.
        let cases: &[&[u8]] = &[
            b"\x61\xF1\x80\x80\xE1\x80\xC2\x62\x80\x63\x80\xBF\x64",
            b"\xC0\xAF\xE0\x80\xBF\xF0\x81\x82\x41",
            b"\xED\xA0\x80\xED\xBF\xBF\xED\xAF\x41",
            b"\xF4\x91\x92\x93\xFF\x41\x80\xBF\x42",
            b"\xE1\x80\xE2\xF0\x91\x92\xF1\xBF\x41",
            b"\xF0\x9F\x98",
            b"\xFE\xFF",
        ];
        for &c in cases {
            let expected = w(&String::from_utf8_lossy(c));
            let (v, ok) = u8_to_16(c);
            assert_eq!(v, expected);
            assert!(!ok);
            let (v32, ok32) = u8_to_32(c);
            assert_eq!(
                v32,
                String::from_utf8_lossy(c).chars().map(|c| c as u32).collect::<Vec<_>>()
            );
            assert!(!ok32);
        }
    }

    #[test]
    fn invalid_utf16() {
        assert_eq!(u16_to_8(&[0xD800]), ("\u{FFFD}".into(), false));
        assert_eq!(u16_to_8(&[0xDC00, 0xD800]), ("\u{FFFD}\u{FFFD}".into(), false));
        assert_eq!(u16_to_8(&[0xD800, 0xD800, 0xDC00]), ("\u{FFFD}\u{10000}".into(), false));
        assert_eq!(u16_to_8(&[0x61, 0xDBFF, 0xDFFF]), ("a\u{10FFFF}".into(), true));
        assert_eq!(u16_to_32(&[0xD800, 0x61]), (vec![0xFFFD, 0x61], false));
    }

    #[test]
    fn invalid_utf32() {
        assert_eq!(
            u32_to_8(&[0xD800, 0x110000, u32::MAX, 0x41]),
            ("\u{FFFD}\u{FFFD}\u{FFFD}A".into(), false)
        );
        assert_eq!(u32_to_16(&[0xDFFF, 0x10000]), (vec![0xFFFD, 0xD800, 0xDC00], false));
    }

    #[test]
    fn lengths_on_all_two_byte_inputs() {
        // Exhaustive over short inputs exercises every UTF-8 error path.
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let s = [a, b, 0xE2, 0x82];
                let expected = w(&String::from_utf8_lossy(&s));
                assert_eq!(u8_to_16(&s).0, expected);
            }
        }
    }

    #[test]
    fn adjustments_utf8_to_utf16() {
        let (v, a, ok) = u8_to_16_adj("a\u{e9}b\u{1F600}".as_bytes());
        assert_eq!(v, w("a\u{e9}b\u{1F600}"));
        assert_eq!(a, vec![1, 2, 1, 4, 4, 2]);
        assert!(ok);
        // A three-byte invalid subpart becomes one U+FFFD; a one-byte one
        // keeps its length, so needs no adjustment.
        let (v, a, ok) = u8_to_16_adj(b"\xE2\x82x\x80");
        assert_eq!(v, vec![0xFFFD, 0x78, 0xFFFD]);
        assert_eq!(a, vec![0, 2, 1]);
        assert!(!ok);
    }

    #[test]
    fn adjustments_utf16_to_utf8() {
        let (v, a, ok) = u16_to_8_adj(&[0x61, 0xE9, 0xD83D, 0xDE00, 0xD800]);
        assert_eq!(v, "a\u{e9}\u{1F600}\u{FFFD}".as_bytes());
        assert_eq!(a, vec![1, 1, 2, 2, 2, 4, 4, 1, 3]);
        assert!(!ok);
    }

    #[test]
    fn adjust_and_unadjust() {
        // Three units at 3 became one; two units at 7 became four.
        let adj = [3, 3, 1, 7, 2, 4];
        let expected = [0, 1, 2, 3, NPOS, NPOS, 4, 5, NPOS, 9, 10, 11];
        for (i, &e) in expected.iter().enumerate() {
            assert_eq!(adjust_offset(&adj, i, NPOS), e, "offset {i}");
        }
        assert_eq!(adjust_offset(&adj, 11, 9), NPOS);
        assert_eq!(adjust_offset(&adj, NPOS, NPOS), NPOS);
        let mut offs = vec![0, 4, 5, 8, 10];
        unadjust_offsets(&adj, &mut offs);
        assert_eq!(offs, vec![0, 6, 7, NPOS, 10]);
        assert_eq!(unadjust_offset(&adj, 7), NPOS);
    }

    #[test]
    fn merge() {
        // first: collapse "aaaa" at 2 to "a"; second, on the result: collapse
        // offset 1 length 3 to 1.
        let first = [2, 4, 1];
        let adjusted = [1, 3, 1];
        let mut out = [0; 6];
        let n = merge_sequential_adjustments(&first, &adjusted, &mut out);
        assert_eq!(&out[..n], &[1, 6, 1]);
        // Disjoint adjustments are interleaved by offset.
        let first = [0, 2, 1, 10, 3, 1];
        let adjusted = [3, 1, 2];
        let mut out = [0; 9];
        let n = merge_sequential_adjustments(&first, &adjusted, &mut out);
        assert_eq!(&out[..n], &[0, 2, 1, 4, 1, 2, 10, 3, 1]);
        let n = merge_sequential_adjustments(&[], &[], &mut out);
        assert_eq!(n, 0);
    }
}
