// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of the splitting in `base/strings/string_split.h`.
//!
//! Nothing here allocates. Splitters report each piece as a `(start, end)`
//! range into the input, written into a caller-provided buffer, and can be
//! resumed: the caller keeps a cursor that starts at 0 and becomes [`DONE`]
//! once the input is used up. That lets the C++ side collect pieces through a
//! small stack buffer and build its result vector with exactly one
//! allocation in the common case.
//!
//! Every function works on 8-bit (`u8`) and 16-bit (`u16`) code units, the
//! same way the C++ templates work on `char` and `char16_t`.

/// Cursor value meaning "no more pieces".
pub const DONE: usize = usize::MAX;

/// An 8- or 16-bit code unit.
pub trait Unit: Copy + Eq {
    fn to_u32(self) -> u32;
    /// Whether `self` is in `kWhitespaceASCII` (for `u8`) or
    /// `kWhitespaceUTF16` (for `u16`), from `base/strings/whitespace_constants.h`.
    fn is_whitespace(self) -> bool;
    /// Index of the first `c` in `hay`.
    #[inline]
    fn find_in(hay: &[Self], c: Self) -> Option<usize> {
        hay.iter().position(|&x| x == c)
    }
}

/// Byte search, like `memchr`. Uses SSE2 (part of the x86-64 baseline) to
/// test 16 bytes per step, and a word-at-a-time fallback elsewhere.
#[inline]
fn find_byte(hay: &[u8], b: u8) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        find_byte_sse2(hay, b)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        find_byte_swar(hay, b)
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn find_byte_sse2(hay: &[u8], b: u8) -> Option<usize> {
    use core::arch::x86_64::*;
    let mut i = 0;
    // SAFETY: SSE2 is always available on x86-64, and each unaligned load
    // reads 16 bytes that are inside `hay`, as the loop conditions check.
    unsafe {
        let needle = _mm_set1_epi8(b as i8);
        let p = hay.as_ptr();
        let mask_at = |i: usize| -> u32 {
            let v = _mm_loadu_si128(p.add(i) as *const __m128i);
            _mm_movemask_epi8(_mm_cmpeq_epi8(v, needle)) as u32
        };
        // 32 bytes per step: most pieces are found in the first step.
        while i + 32 <= hay.len() {
            let mask = mask_at(i) | (mask_at(i + 16) << 16);
            if mask != 0 {
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 32;
        }
        if i + 16 <= hay.len() {
            let mask = mask_at(i);
            if mask != 0 {
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    find_byte_swar(&hay[i..], b).map(|j| i + j)
}

/// Word-at-a-time byte search: about one step per 8 bytes.
#[inline]
fn find_byte_swar(hay: &[u8], b: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let pattern = LO * b as u64;
    let mut chunks = hay.chunks_exact(8);
    for (i, chunk) in chunks.by_ref().enumerate() {
        let x = u64::from_le_bytes(chunk.try_into().unwrap()) ^ pattern;
        // The lowest set bit marks the first zero byte of `x`, i.e. the first
        // match. (Bits above it can be false positives, and are ignored.)
        let found = x.wrapping_sub(LO) & !x & HI;
        if found != 0 {
            return Some(i * 8 + (found.trailing_zeros() / 8) as usize);
        }
    }
    let rest = chunks.remainder();
    rest.iter().position(|&x| x == b).map(|i| hay.len() - rest.len() + i)
}

#[inline(always)]
fn is_ascii_whitespace(c: u32) -> bool {
    matches!(c, 0x09..=0x0D | 0x20)
}

impl Unit for u8 {
    #[inline(always)]
    fn to_u32(self) -> u32 {
        self as u32
    }
    #[inline(always)]
    fn is_whitespace(self) -> bool {
        is_ascii_whitespace(self as u32)
    }
    #[inline]
    fn find_in(hay: &[u8], c: u8) -> Option<usize> {
        find_byte(hay, c)
    }
}

impl Unit for u16 {
    #[inline(always)]
    fn to_u32(self) -> u32 {
        self as u32
    }
    #[inline(always)]
    fn is_whitespace(self) -> bool {
        let c = self as u32;
        if c < 0x80 {
            return is_ascii_whitespace(c);
        }
        matches!(
            c,
            0x0085 | 0x00A0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
        )
    }
}

/// Answers "is `c` one of the separators?" quickly. For bytes with more than
/// one separator it uses a 256-bit table, so the cost per input byte does not
/// grow with the number of separators.
enum SepSet<'a, C: Unit> {
    None,
    One(C),
    Table([u64; 4]),
    List(&'a [C]),
}

impl<'a, C: Unit> SepSet<'a, C> {
    fn new(seps: &'a [C]) -> Self {
        match seps.len() {
            0 => SepSet::None,
            1 => SepSet::One(seps[0]),
            _ if core::mem::size_of::<C>() == 1 => {
                let mut t = [0u64; 4];
                for &s in seps {
                    let b = s.to_u32() as usize;
                    t[b >> 6] |= 1 << (b & 63);
                }
                SepSet::Table(t)
            }
            _ => SepSet::List(seps),
        }
    }

    #[inline(always)]
    fn contains(&self, c: C) -> bool {
        match self {
            SepSet::None => false,
            SepSet::One(s) => c == *s,
            SepSet::Table(t) => {
                let b = c.to_u32() as usize;
                t[b >> 6] & (1 << (b & 63)) != 0
            }
            SepSet::List(l) => l.contains(&c),
        }
    }

    /// Index of the last separator.
    #[inline]
    fn rfind(&self, input: &[C]) -> Option<usize> {
        input.iter().rposition(|&c| self.contains(c))
    }
}

/// Index of the first occurrence of `needle` in `input`. `needle` must not be
/// empty.
#[inline]
fn find_substr<C: Unit>(input: &[C], needle: &[C]) -> Option<usize> {
    debug_assert!(!needle.is_empty());
    let (first, rest) = (needle[0], &needle[1..]);
    let last_start = input.len().checked_sub(needle.len())?;
    let mut i = 0;
    while i <= last_start {
        let off = C::find_in(&input[i..=last_start], first)?;
        i += off;
        if input[i + 1..i + needle.len()] == *rest {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Narrows `start..end` to drop leading and trailing whitespace.
#[inline]
fn trim<C: Unit>(input: &[C], mut start: usize, mut end: usize) -> (usize, usize) {
    while start < end && input[start].is_whitespace() {
        start += 1;
    }
    while end > start && input[end - 1].is_whitespace() {
        end -= 1;
    }
    (start, end)
}

/// Options shared by the splitters.
#[derive(Clone, Copy, Debug)]
pub struct SplitOptions {
    /// `TRIM_WHITESPACE`.
    pub trim: bool,
    /// `SPLIT_WANT_NONEMPTY`.
    pub nonempty: bool,
}

/// Stores `(start, end)` as piece number `n` of `out`, applying the options.
/// Returns the new piece count.
#[inline(always)]
fn emit<C: Unit>(
    input: &[C],
    opts: SplitOptions,
    (start, end): (usize, usize),
    out: &mut [usize],
    n: usize,
) -> usize {
    let (s, e) = if opts.trim { trim(input, start, end) } else { (start, end) };
    if opts.nonempty && s == e {
        return n;
    }
    out[2 * n] = s;
    out[2 * n + 1] = e;
    n + 1
}

/// The loop shared by the splitters. `find(hay)` returns the index of the
/// next delimiter in `hay`, which is `step` units long. Inlined into each
/// caller so that `find` is specialized and the loop stays tight.
#[inline(always)]
fn split_with<C: Unit>(
    input: &[C],
    opts: SplitOptions,
    cursor: &mut usize,
    out: &mut [usize],
    step: usize,
    find: impl Fn(&[C]) -> Option<usize>,
) -> usize {
    let cap = out.len() / 2;
    let mut n = 0;
    while *cursor != DONE && n < cap {
        let start = *cursor;
        let range = match find(&input[start..]) {
            Some(i) => {
                *cursor = start + i + step;
                (start, start + i)
            }
            None => {
                *cursor = DONE;
                (start, input.len())
            }
        };
        n = emit(input, opts, range, out, n);
    }
    n
}

/// `SplitString` / `SplitStringPiece`: splits `input` wherever any unit of
/// `separators` occurs.
///
/// Writes up to `out.len() / 2` pieces into `out` as `start, end` pairs and
/// returns how many it wrote. `*cursor` must be 0 on the first call; call
/// again until it is [`DONE`].
pub fn split_any<C: Unit>(
    input: &[C],
    separators: &[C],
    opts: SplitOptions,
    cursor: &mut usize,
    out: &mut [usize],
) -> usize {
    if input.is_empty() {
        *cursor = DONE;
        return 0;
    }
    match SepSet::new(separators) {
        SepSet::None => split_with(input, opts, cursor, out, 1, |_| None),
        SepSet::One(s) => split_with(input, opts, cursor, out, 1, |h| C::find_in(h, s)),
        set => split_with(input, opts, cursor, out, 1, |h| h.iter().position(|&c| set.contains(c))),
    }
}

/// `SplitStringUsingSubstr` / `SplitStringPieceUsingSubstr`: splits `input`
/// wherever the whole of `delimiter` occurs. An empty delimiter yields the
/// whole input as the only piece, untrimmed and even when empty, as the C++
/// version does. Resumable like [`split_any`].
pub fn split_substr<C: Unit>(
    input: &[C],
    delimiter: &[C],
    opts: SplitOptions,
    cursor: &mut usize,
    out: &mut [usize],
) -> usize {
    match delimiter.len() {
        0 => {
            if *cursor == DONE || out.len() < 2 {
                return 0;
            }
            *cursor = DONE;
            out[0] = 0;
            out[1] = input.len();
            1
        }
        1 => {
            let d = delimiter[0];
            split_with(input, opts, cursor, out, 1, |h| C::find_in(h, d))
        }
        len => split_with(input, opts, cursor, out, len, |h| find_substr(h, delimiter)),
    }
}

/// `SplitStringIntoKeyValue*PairsUsingSubstr`: splits `input` into pairs at
/// `pair_delimiter` (trimmed, empty pairs dropped), then each pair into key
/// and value at the first `kv_delimiter`. Repeated `kv_delimiter`s before the
/// value are skipped.
///
/// Writes up to `out.len() / 4` pairs as `key_start, key_end, value_start,
/// value_end` and returns how many. A pair with no delimiter gets an empty key
/// and value; one with nothing after the delimiter gets an empty value. Both
/// clear `*ok`, which the caller sets to true before the first call.
/// Resumable like [`split_any`].
pub fn split_key_value_pairs(
    input: &[u8],
    kv_delimiter: u8,
    pair_delimiter: &[u8],
    cursor: &mut usize,
    ok: &mut bool,
    out: &mut [usize],
) -> usize {
    let opts = SplitOptions { trim: true, nonempty: true };
    let cap = out.len() / 4;
    let mut n = 0;
    let mut piece = [0usize; 2];
    while n < cap && split_substr(input, pair_delimiter, opts, cursor, &mut piece) == 1 {
        let (s, e) = (piece[0], piece[1]);
        let pair = &input[s..e];
        let o = &mut out[4 * n..4 * n + 4];
        match pair.iter().position(|&c| c == kv_delimiter) {
            None => {
                *ok = false;
                o.copy_from_slice(&[s, s, s, s]);
            }
            Some(k) => match pair[k..].iter().position(|&c| c != kv_delimiter) {
                None => {
                    *ok = false;
                    o.copy_from_slice(&[s, s + k, e, e]);
                }
                Some(v) => o.copy_from_slice(&[s, s + k, s + k + v, e]),
            },
        }
        n += 1;
    }
    n
}

/// Index of the first unit of `input` in `separators`, for `SplitStringOnce`.
pub fn find_first_of<C: Unit>(input: &[C], separators: &[C]) -> Option<usize> {
    match SepSet::new(separators) {
        SepSet::One(s) => C::find_in(input, s),
        set => input.iter().position(|&c| set.contains(c)),
    }
}

/// Index of the last unit of `input` in `separators`, for `RSplitStringOnce`.
pub fn find_last_of<C: Unit>(input: &[C], separators: &[C]) -> Option<usize> {
    SepSet::new(separators).rfind(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: SplitOptions = SplitOptions { trim: false, nonempty: false };
    const TRIM: SplitOptions = SplitOptions { trim: true, nonempty: false };
    const NONEMPTY: SplitOptions = SplitOptions { trim: false, nonempty: true };
    const TRIM_NONEMPTY: SplitOptions = SplitOptions { trim: true, nonempty: true };

    /// Runs a resumable splitter to the end with a tiny buffer, so resumption
    /// is exercised, and returns the pieces as strings.
    fn collect(
        f: impl Fn(&mut usize, &mut [usize]) -> usize,
        input: &str,
        chunk: usize,
    ) -> Vec<String> {
        let mut out = vec![0usize; 2 * chunk];
        let mut cursor = 0;
        let mut v = Vec::new();
        while cursor != DONE {
            let n = f(&mut cursor, &mut out);
            for i in 0..n {
                v.push(input[out[2 * i]..out[2 * i + 1]].to_string());
            }
        }
        v
    }

    fn any(input: &str, seps: &str, o: SplitOptions) -> Vec<String> {
        let r = collect(|c, out| split_any(input.as_bytes(), seps.as_bytes(), o, c, out), input, 1);
        assert_eq!(
            r,
            collect(|c, out| split_any(input.as_bytes(), seps.as_bytes(), o, c, out), input, 64)
        );
        r
    }

    fn substr(input: &str, d: &str, o: SplitOptions) -> Vec<String> {
        let r = collect(|c, out| split_substr(input.as_bytes(), d.as_bytes(), o, c, out), input, 1);
        assert_eq!(
            r,
            collect(|c, out| split_substr(input.as_bytes(), d.as_bytes(), o, c, out), input, 64)
        );
        r
    }

    #[test]
    fn split_any_cases() {
        assert_eq!(any("", ",", ALL), Vec::<String>::new());
        assert_eq!(any(",,", ",", ALL), vec!["", "", ""]);
        assert_eq!(any(",,", ",", NONEMPTY), Vec::<String>::new());
        assert_eq!(any("a,b,c", ",", ALL), vec!["a", "b", "c"]);
        assert_eq!(any(" a , b ", ",", TRIM), vec!["a", "b"]);
        assert_eq!(any("a, ,b", ",", TRIM_NONEMPTY), vec!["a", "b"]);
        assert_eq!(any("a,b;c d", ",; ", ALL), vec!["a", "b", "c", "d"]);
        assert_eq!(any("abc", "", ALL), vec!["abc"]);
        assert_eq!(any("abc- def--ghi", "-", TRIM), vec!["abc", "def", "", "ghi"]);
        assert_eq!(any("\t\n\x0b\x0c\r ", ",", TRIM), vec![""]);
        assert_eq!(any("\t\n\x0b\x0c\r ", ",", TRIM_NONEMPTY), Vec::<String>::new());
    }

    #[test]
    fn split_substr_cases() {
        assert_eq!(substr("", "DELIM", ALL), vec![""]);
        assert_eq!(substr("", "DELIM", NONEMPTY), Vec::<String>::new());
        assert_eq!(substr("", "", NONEMPTY), vec![""]);
        assert_eq!(substr(" a ", "", TRIM_NONEMPTY), vec![" a "]);
        assert_eq!(substr("abcDELIMITERdef", "DELIMITER", ALL), vec!["abc", "def"]);
        assert_eq!(substr("DELIMDELIM", "DELIM", ALL), vec!["", "", ""]);
        assert_eq!(substr("aaa", "aa", ALL), vec!["", "a"]);
        assert_eq!(substr("a\r\n\r\nb ", "\r\n", TRIM_NONEMPTY), vec!["a", "b"]);
        assert_eq!(substr("abab", "abc", ALL), vec!["abab"]);
    }

    #[test]
    fn utf16_whitespace() {
        let s: Vec<u16> = "\u{3000}a\u{a0}, \u{2028}b\u{85}".encode_utf16().collect();
        let sep: Vec<u16> = ",".encode_utf16().collect();
        let mut out = [0usize; 8];
        let mut c = 0;
        let n = split_any(&s, &sep, TRIM, &mut c, &mut out);
        assert_eq!(n, 2);
        assert_eq!(&s[out[0]..out[1]], &[b'a' as u16]);
        assert_eq!(&s[out[2]..out[3]], &[b'b' as u16]);
        // U+FEFF and U+200B are not whitespace for base.
        assert!(!0xFEFFu16.is_whitespace());
        assert!(!0x200Bu16.is_whitespace());
    }

    fn kv(input: &str, kvd: u8, pd: &str) -> (bool, Vec<(String, String)>) {
        let mut out = [0usize; 4];
        let mut cursor = 0;
        let mut ok = true;
        let mut v = Vec::new();
        loop {
            let n = split_key_value_pairs(
                input.as_bytes(),
                kvd,
                pd.as_bytes(),
                &mut cursor,
                &mut ok,
                &mut out,
            );
            if n == 0 {
                break;
            }
            v.push((input[out[0]..out[1]].to_string(), input[out[2]..out[3]].to_string()));
        }
        (ok, v)
    }

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn key_value_cases() {
        assert_eq!(kv("", b':', ","), (true, vec![]));
        assert_eq!(kv("a:1,b:2", b':', ","), (true, pairs(&[("a", "1"), ("b", "2")])));
        assert_eq!(kv("a::1", b':', ","), (true, pairs(&[("a", "1")])));
        assert_eq!(kv("a,b:2", b':', ","), (false, pairs(&[("", ""), ("b", "2")])));
        assert_eq!(kv("a:,b:2", b':', ","), (false, pairs(&[("a", ""), ("b", "2")])));
        assert_eq!(kv(" a : 1 ,, ", b':', ","), (true, pairs(&[("a ", " 1")])));
        assert_eq!(kv("a:1--b:2", b':', "--"), (true, pairs(&[("a", "1"), ("b", "2")])));
        // An empty pair delimiter keeps the whole, untrimmed input as one pair.
        assert_eq!(kv("", b':', ""), (false, pairs(&[("", "")])));
        assert_eq!(kv(" a:b ", b':', ""), (true, pairs(&[(" a", "b ")])));
    }

    #[test]
    fn once() {
        assert_eq!(find_first_of(b"a=b=c", b"="), Some(1));
        assert_eq!(find_last_of(b"a=b=c", b"="), Some(3));
        assert_eq!(find_first_of(b"a:b=c", b"=:"), Some(1));
        assert_eq!(find_last_of(b"a:b=c", b"=:"), Some(3));
        assert_eq!(find_first_of(b"abc", b""), None);
        assert_eq!(find_last_of(b"abc", b"x"), None);
        assert_eq!(find_first_of(b"", b"x"), None);
    }

    #[test]
    fn find_byte_matches_naive() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for len in 0..80 {
            for _ in 0..200 {
                let hay: Vec<u8> = (0..len)
                    .map(|_| {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        [0u8, 1, 0x7f, 0x80, 0x81, 0xfe, 0xff, b','][(seed % 8) as usize]
                    })
                    .collect();
                for b in [0u8, 1, 0x7f, 0x80, 0x81, 0xfe, 0xff, b',', b'x'] {
                    let want = hay.iter().position(|&x| x == b);
                    assert_eq!(find_byte(&hay, b), want);
                    assert_eq!(find_byte_swar(&hay, b), want);
                }
            }
        }
    }

    #[test]
    fn sep_table_high_bytes() {
        let input = [1u8, 0xFF, 2, 0x80, 3];
        let mut out = [0usize; 16];
        let mut c = 0;
        assert_eq!(split_any(&input, &[0xFF, 0x80], ALL, &mut c, &mut out), 3);
    }
}
