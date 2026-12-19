// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Wildcard matching behind `base::MatchPattern()` in `base/strings/pattern.h`.
//!
//! This module is plain Rust with no FFI dependency; `pattern_rust.rs` is the
//! `cxx` bridge. The semantics are exactly those of the previous C++
//! implementation:
//!
//! * `*` matches zero or more characters, `?` matches zero or one character,
//!   and `\` makes the next `*`, `?` or `\` literal.
//! * Matching is greedy and does not backtrack: after each run of wildcards
//!   the following literal piece is matched at its first possible position.
//! * Characters are decoded the way ICU's `U8_NEXT` / `U16_NEXT` decode them.
//!   An ill-formed UTF-8 sequence counts as one character that matches no
//!   pattern character. In UTF-16 an unpaired surrogate is a character of its
//!   own and matches the same unpaired surrogate.

/// What the decoder returns for an ill-formed UTF-8 sequence (ICU's
/// `U_SENTINEL`).
const SENTINEL: i32 = -1;

/// A UTF-8 or UTF-16 code unit.
pub trait CodeUnit: Copy + Eq {
    const STAR: Self;
    const QUESTION: Self;
    const BACKSLASH: Self;

    /// Decodes the character that starts at `s[*i]`, which must be in bounds,
    /// and advances `*i` past it. Returns the code point, or `SENTINEL` for an
    /// ill-formed sequence.
    fn next(s: &[Self], i: &mut usize) -> i32;

    /// Whether this unit is a whole well-formed character on its own (ASCII
    /// in UTF-8, a non-surrogate in UTF-16). Such a character only matches
    /// the same unit.
    fn is_single(self) -> bool;
}

/// `CBU8_LEAD3_T1_BITS` from ICU: for the low nibble of a 3-byte lead, a bit
/// set of the valid top-3-bit values of the first trail byte.
const LEAD3_T1_BITS: [u8; 16] = [
    0x20, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x10, 0x30, 0x30,
];

/// `CBU8_LEAD4_T1_BITS` from ICU: for the top nibble of the first trail
/// byte, a bit set of the valid 4-byte leads (minus 0xF0).
const LEAD4_T1_BITS: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1E, 0x0F, 0x0F, 0x0F, 0x00, 0x00, 0x00, 0x00,
];

impl CodeUnit for u8 {
    const STAR: u8 = b'*';
    const QUESTION: u8 = b'?';
    const BACKSLASH: u8 = b'\\';

    #[inline(always)]
    fn next(s: &[u8], i: &mut usize) -> i32 {
        let lead = s[*i];
        *i += 1;
        if lead < 0x80 {
            return lead as i32;
        }
        next_non_ascii_utf8(s, i, lead)
    }

    #[inline(always)]
    fn is_single(self) -> bool {
        self < 0x80
    }
}

/// The rest of a transcription of ICU's `CBU8_NEXT`, for a non-ASCII `lead`
/// that was at `s[*i - 1]`: it consumes the longest prefix of a well-formed
/// sequence (at least the lead) and returns `SENTINEL` if that prefix is not
/// a whole character.
#[inline(never)]
fn next_non_ascii_utf8(s: &[u8], i: &mut usize, lead: u8) -> i32 {
    let len = s.len();
    let trail = |b: u8| b.wrapping_sub(0x80);
    let mut c: i32;
    if lead >= 0xE0 {
        if lead < 0xF0 {
            // U+0800..U+FFFF, except surrogates.
            c = (lead & 0x0F) as i32;
            if *i == len || LEAD3_T1_BITS[c as usize] & (1 << (s[*i] >> 5)) == 0 {
                return SENTINEL;
            }
            c = (c << 6) | (s[*i] & 0x3F) as i32;
        } else {
            // U+10000..U+10FFFF.
            c = lead as i32 - 0xF0;
            if *i == len || c > 4 || LEAD4_T1_BITS[(s[*i] >> 4) as usize] & (1 << c) == 0 {
                return SENTINEL;
            }
            c = (c << 6) | (s[*i] & 0x3F) as i32;
            *i += 1;
            if *i == len {
                return SENTINEL;
            }
            let t = trail(s[*i]);
            if t > 0x3F {
                return SENTINEL;
            }
            c = (c << 6) | t as i32;
        }
        // Valid second-to-last trail byte.
        *i += 1;
        if *i == len {
            return SENTINEL;
        }
    } else {
        // U+0080..U+07FF.
        if *i == len || lead < 0xC2 {
            return SENTINEL;
        }
        c = (lead & 0x1F) as i32;
    }
    // Last trail byte.
    let t = trail(s[*i]);
    if t > 0x3F {
        return SENTINEL;
    }
    *i += 1;
    (c << 6) | t as i32
}

impl CodeUnit for u16 {
    const STAR: u16 = b'*' as u16;
    const QUESTION: u16 = b'?' as u16;
    const BACKSLASH: u16 = b'\\' as u16;

    /// A transcription of ICU's `CBU16_NEXT`. Unpaired surrogates decode to
    /// their own value.
    #[inline(always)]
    fn next(s: &[u16], i: &mut usize) -> i32 {
        let c = s[*i];
        *i += 1;
        if is_lead_surrogate(c) && *i != s.len() && is_trail_surrogate(s[*i]) {
            let c2 = s[*i];
            *i += 1;
            return 0x10000 + (((c as i32) - 0xD800) << 10) + ((c2 as i32) - 0xDC00);
        }
        c as i32
    }

    #[inline(always)]
    fn is_single(self) -> bool {
        self & 0xF800 != 0xD800
    }
}

#[inline]
fn is_lead_surrogate(c: u16) -> bool {
    c & 0xFC00 == 0xD800
}

#[inline]
fn is_trail_surrogate(c: u16) -> bool {
    c & 0xFC00 == 0xDC00
}

#[inline]
fn is_wildcard<T: CodeUnit>(c: T) -> bool {
    c == T::STAR || c == T::QUESTION
}

/// Consumes a run of wildcards at `pattern[*p..]`. Returns the most characters
/// the run can match: `None` (any number) if it has a `*`, otherwise the
/// number of `?`.
fn eat_wildcards<T: CodeUnit>(pattern: &[T], p: &mut usize) -> Option<usize> {
    let mut question_marks = 0usize;
    let mut has_star = false;
    while let Some(&c) = pattern.get(*p) {
        if c == T::QUESTION {
            question_marks += 1;
        } else if c == T::STAR {
            has_star = true;
        } else {
            break;
        }
        // Wildcards are single units.
        *p += 1;
    }
    if has_star {
        None
    } else {
        Some(question_marks)
    }
}

/// If the literal piece at `pattern[start..]` has no escapes and only
/// well-formed characters, none of them an unpaired UTF-16 surrogate, returns
/// the index where it ends: at the next wildcard or the end of the pattern.
///
/// Such a piece matches a character-aligned position in a string exactly when
/// the units there are the same as the piece's. And because its first unit
/// can only ever start a character, every position that holds that unit is
/// character-aligned.
fn plain_piece_end<T: CodeUnit>(pattern: &[T], start: usize) -> Option<usize> {
    let mut i = start;
    while let Some(&c) = pattern.get(i) {
        if is_wildcard(c) {
            break;
        }
        if c == T::BACKSLASH {
            return None;
        }
        if c.is_single() {
            i += 1;
        } else if let SENTINEL | 0xD800..=0xDFFF = T::next(pattern, &mut i) {
            return None;
        }
    }
    Some(i)
}

/// Finds the first occurrence of a non-empty `piece` (see `plain_piece_end`)
/// in `string[*s..]`. If `at_end`, the occurrence must also end the string.
/// On success, advances `*s` past it.
///
/// This gives the same result as the general search in `search_for_chars`
/// with unlimited distance, but compares whole runs of units instead of
/// decoding character by character.
fn find_plain_piece<T: CodeUnit>(piece: &[T], at_end: bool, string: &[T], s: &mut usize) -> bool {
    let rest = &string[*s..];
    if at_end {
        // Only the occurrence that ends the string can succeed.
        if rest.ends_with(piece) {
            *s = string.len();
            return true;
        }
        return false;
    }
    let first = piece[0];
    let mut i = 0;
    while let Some(offset) = rest[i..].iter().position(|&c| c == first) {
        i += offset;
        if rest[i..].starts_with(piece) {
            *s += i + piece.len();
            return true;
        }
        i += 1;
    }
    false
}

/// Finds the literal piece at `pattern[*p..]` (up to the next unescaped
/// wildcard or the end of the pattern) in `string[*s..]`, starting at most
/// `max_distance` characters in (unlimited if `None`). A piece that ends the
/// pattern must also end the string. On success, advances both indices past
/// the match.
fn search_for_chars<T: CodeUnit>(
    pattern: &[T],
    p: &mut usize,
    string: &[T],
    s: &mut usize,
    mut max_distance: Option<usize>,
) -> bool {
    let pattern_start = *p;
    let mut string_start = *s;

    if max_distance.is_none() {
        // A piece that is just the end of the pattern matches the rest of the
        // string, whatever it is.
        if pattern_start == pattern.len() {
            *s = string.len();
            return true;
        }
        if let Some(end) = plain_piece_end(pattern, pattern_start) {
            let piece = &pattern[pattern_start..end];
            if !find_plain_piece(piece, end == pattern.len(), string, s) {
                return false;
            }
            *p = end;
            return true;
        }
    }

    // Deliberately not reset when restarting at the next character: this
    // matches the previous implementation exactly, including after a pattern
    // that ends with a lone backslash.
    let mut escape = false;
    loop {
        if *p == pattern.len() {
            // At the end of the pattern, only the end of the string is a
            // match; anything else is a mismatch.
            if *s == string.len() {
                return true;
            }
        } else {
            let pc = pattern[*p];
            // An unescaped wildcard ends the piece.
            if !escape && is_wildcard(pc) {
                return true;
            }
            // Skip an escape character, and take the next one literally.
            if !escape && pc == T::BACKSLASH {
                escape = true;
                *p += 1;
                continue;
            }
            escape = false;

            if *s == string.len() {
                return false;
            }

            if pc.is_single() {
                // Fast path: whatever character starts at `string[*s]`, it is
                // equal to `pc` exactly when its first unit is.
                if pc == string[*s] {
                    *p += 1;
                    *s += 1;
                    continue;
                }
            } else {
                let mut pattern_next = *p;
                let mut string_next = *s;
                let pattern_char = T::next(pattern, &mut pattern_next);
                if pattern_char != SENTINEL && pattern_char == T::next(string, &mut string_next) {
                    *p = pattern_next;
                    *s = string_next;
                    continue;
                }
            }
        }

        // Mismatch: give up if the piece cannot start any later, otherwise
        // restart the piece one character further into the string.
        match &mut max_distance {
            Some(0) => return false,
            Some(d) => *d -= 1,
            None => {}
        }
        *p = pattern_start;
        T::next(string, &mut string_start);
        *s = string_start;
    }
}

/// Returns whether `string` matches `pattern`. See the module comment.
pub fn match_pattern<T: CodeUnit>(string: &[T], pattern: &[T]) -> bool {
    let mut p = 0;
    let mut s = 0;
    loop {
        let max_distance = eat_wildcards(pattern, &mut p);
        if !search_for_chars(pattern, &mut p, string, &mut s, max_distance) {
            return false;
        }
        if p == pattern.len() {
            return true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(string: &str, pattern: &str) -> bool {
        m8(string.as_bytes(), pattern.as_bytes())
    }

    fn m8(string: &[u8], pattern: &[u8]) -> bool {
        match_pattern(string, pattern)
    }

    fn m16(string: &str, pattern: &str) -> bool {
        let s: Vec<u16> = string.encode_utf16().collect();
        let p: Vec<u16> = pattern.encode_utf16().collect();
        match_pattern(&s, &p)
    }

    // The cases from pattern_unittest.cc.
    #[test]
    fn match_pattern_test() {
        assert!(m("www.google.com", "*.com"));
        assert!(m("www.google.com", "*"));
        assert!(!m("www.google.com", "www*.g*.org"));
        assert!(m("Hello", "H?l?o"));
        assert!(!m("www.google.com", "http://*)"));
        assert!(!m("www.msn.com", "*.COM"));
        assert!(m("Hello*1234", "He??o\\*1*"));
        assert!(!m("", "*.*"));
        assert!(m("", "*"));
        assert!(m("", "?"));
        assert!(m("", ""));
        assert!(!m("Hello", ""));
        assert!(m("Hello*", "Hello*"));
        assert!(m("abcd", "*???"));
        assert!(!m("abcd", "???"));
        assert!(m("abcb", "a*b"));
        assert!(!m("abcb", "a?b"));

        assert!(m8(b"heart: \xe2\x99\xa0", b"*\xe2\x99\xa0"));
        assert!(m8(b"heart: \xe2\x99\xa0.", b"heart: ?."));
        assert!(m8(b"hearts: \xe2\x99\xa0\xe2\x99\xa0", b"*"));
        assert!(m8(b"invalid: \xef\xbf\xbe", b"invalid: ?"));
        assert!(!m8(b"\xf4\x90\x80\x80", b"\xf4\x90\x80\x80"));

        assert!(m16("www.google.com", "*.com"));
        assert!(m16("Hello*1234", "He??o\\*1*"));

        assert!(m("Hello", "He********************************o"));
        assert!(m("123456789012345678", "?????????????????*"));
        assert!(m("aaaaaaaaaaab", "a*a*a*a*a*a*a*a*a*a*a*b"));
    }

    #[test]
    fn greedy_without_backtracking() {
        // A piece that ends the pattern must also end the string, so the
        // search moves past the first ".com".
        assert!(m("a.com.com", "*.com"));
        // "?" matches at most one character.
        assert!(m("ab", "a?b"));
        assert!(m("axb", "a?b"));
        assert!(!m("axxb", "a?b"));
        assert!(m("axxb", "a??b"));
    }

    #[test]
    fn literal_search_after_star() {
        assert!(m("xxabcxx", "*abc*"));
        assert!(!m("xxabxcx", "*abc*"));
        assert!(m("aaab", "*aab"));
        assert!(m("ab.ab.c", "*ab.c"));
        assert!(m("caf\u{e9} \u{2660}!", "*\u{2660}*"));
        // An ill-formed piece never matches, even against the same bytes.
        assert!(!m8(b"x\xff", b"*\xff"));
        assert!(!m8(b"x\xffy", b"*\xff*"));
    }

    #[test]
    fn escapes() {
        assert!(m("a?", "a\\?"));
        assert!(!m("ab", "a\\?"));
        assert!(m("a\\", "a\\\\"));
        // A trailing lone backslash escapes nothing.
        assert!(m("a", "a\\"));
        assert!(!m("ab", "a\\"));
        assert!(m("ab", "*\\"));
    }

    #[test]
    fn utf8_decoding_matches_icu() {
        let mut i = 0;
        assert_eq!(u8::next(b"\xe2\x99\xa0", &mut i), 0x2660);
        assert_eq!(i, 3);
        // Surrogates are ill-formed; only the lead is consumed.
        i = 0;
        assert_eq!(u8::next(b"\xed\xa0\x80", &mut i), SENTINEL);
        assert_eq!(i, 1);
        // Truncated sequences consume what is there.
        i = 0;
        assert_eq!(u8::next(b"\xf0\x9f\x98", &mut i), SENTINEL);
        assert_eq!(i, 3);
        i = 0;
        assert_eq!(u8::next(b"\xf0\x9f\x98\x80", &mut i), 0x1F600);
        assert_eq!(i, 4);
        i = 0;
        assert_eq!(u8::next(b"\xc0\x80", &mut i), SENTINEL);
        assert_eq!(i, 1);
        i = 0;
        assert_eq!(u8::next(b"\xf5\x80", &mut i), SENTINEL);
        assert_eq!(i, 1);
        // Above U+10FFFF.
        i = 0;
        assert_eq!(u8::next(b"\xf4\x90\x80\x80", &mut i), SENTINEL);
        assert_eq!(i, 1);
    }

    #[test]
    fn utf16_unpaired_surrogates() {
        let s = [0xD800u16, b'a' as u16];
        assert!(match_pattern(&s, &s));
        assert!(match_pattern(&s, &[b'?' as u16, b'a' as u16]));
        let pair = [0xD83Du16, 0xDE00];
        assert!(match_pattern(&pair, &[b'?' as u16]));
        // A lone trail surrogate in the pattern does not match half a pair.
        assert!(!match_pattern(&pair, &[b'*' as u16, 0xDE00]));
        // Nor a lone lead surrogate.
        assert!(!match_pattern(&pair, &[b'*' as u16, 0xD83D, b'*' as u16]));
        assert!(match_pattern(&pair, &[b'*' as u16, 0xD83D, 0xDE00, b'*' as u16]));
    }
}
