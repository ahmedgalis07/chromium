// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of the cookie line parsing behind
//! `net/cookies/parsed_cookie.h`.
//!
//! This module has no FFI dependencies so that it can be unit tested on its
//! own. The `cxx` bridge in `parsed_cookie_rust.rs` exposes it to C++.
//!
//! Parsing never allocates. It reports byte ranges into the input, and C++
//! copies out only the pairs it keeps, once the whole line is known to be
//! valid. The previous C++ implementation built a `std::string` pair for every
//! token/value it saw, lowercased attribute names into a second copy, and
//! threw all of it away when a later attribute made the cookie invalid.
//!
//! The grammar follows RFC 6265bis section 5.2, with the leniencies the
//! previous implementation had (see the comments on each function); the
//! behavior is byte-for-byte identical.

use std::ops::Range;

/// Maximum length of a cookie's name plus its value.
pub const MAX_NAME_PLUS_VALUE_SIZE: usize = 4096;
/// Maximum length of each attribute value.
pub const MAX_ATTRIBUTE_VALUE_SIZE: usize = 1024;

/// Why a cookie line or name/value pair was rejected. Mirrors the subset of
/// `CookieInclusionStatus::ExclusionReason` that parsing can produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exclusion {
    None,
    DisallowedCharacter,
    NoCookieContent,
    NameValuePairExceedsMaxSize,
}

/// Mirrors `net::NamelessCookieLineParseType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamelessType {
    BareToken,
    BareTokenMatchingAttributeName,
    EqualsPrecedingToken,
    NamelessWithAmbiguousValue,
}

/// The attributes `ParsedCookie` keeps an index for. The order is shared with
/// `ParsedCookie::AttributeIndex` in parsed_cookie.h.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Attribute {
    Path,
    Domain,
    Expires,
    MaxAge,
    Secure,
    HttpOnly,
    SameSite,
    Priority,
    Partitioned,
    /// Any other attribute name, or the cookie's own name/value pair.
    Other,
}

/// The known attribute names, lowercase, indexed by `Attribute`.
pub const ATTRIBUTE_NAMES: [&[u8]; 9] = [
    b"path",
    b"domain",
    b"expires",
    b"max-age",
    b"secure",
    b"httponly",
    b"samesite",
    b"priority",
    b"partitioned",
];
/// Returns the attribute whose name is `name`, ignoring ASCII case.
pub fn attribute_for_name(name: &[u8]) -> Attribute {
    // Pick the one candidate by length and first letter, then compare once.
    let Some(&first) = name.first() else {
        return Attribute::Other;
    };
    let attr = match (name.len(), first | 0x20) {
        (4, b'p') => Attribute::Path,
        (6, b'd') => Attribute::Domain,
        (7, b'e') => Attribute::Expires,
        (7, b'm') => Attribute::MaxAge,
        (6, b's') => Attribute::Secure,
        (8, b'h') => Attribute::HttpOnly,
        (8, b's') => Attribute::SameSite,
        (8, b'p') => Attribute::Priority,
        (11, b'p') => Attribute::Partitioned,
        _ => return Attribute::Other,
    };
    if name.eq_ignore_ascii_case(ATTRIBUTE_NAMES[attr as usize]) {
        attr
    } else {
        Attribute::Other
    }
}

#[inline(always)]
fn is_whitespace(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

#[inline(always)]
fn is_terminator(c: u8) -> bool {
    c == b'\n' || c == b'\r' || c == 0
}

/// Matches `HttpUtil::IsControlChar()`: 0x00-0x1F and 0x7F.
#[inline(always)]
fn is_control(c: u8) -> bool {
    c <= 0x1f || c == 0x7f
}

#[inline(always)]
fn is_invalid_in_value(c: u8) -> bool {
    is_control(c) || c == b';'
}

// Scanning helpers that test 8 bytes at a time ("SWAR"). Cookie values can
// be kilobytes long, and byte-at-a-time loops were the bulk of the parsing
// time for them. Each word test below only says whether some byte of the
// word matches; `find` then locates it byte by byte.
const LO: u64 = 0x0101_0101_0101_0101;
const HI: u64 = 0x8080_8080_8080_8080;

/// Nonzero iff some byte of `x` is zero.
#[inline(always)]
const fn has_zero(x: u64) -> u64 {
    x.wrapping_sub(LO) & !x & HI
}

/// Nonzero iff some byte of `x` equals `b`.
#[inline(always)]
const fn has_byte(x: u64, b: u8) -> u64 {
    has_zero(x ^ (LO * b as u64))
}

/// Nonzero iff some byte of `x` is below `n`, for `n <= 128`.
#[inline(always)]
const fn has_less(x: u64, n: u8) -> u64 {
    x.wrapping_sub(LO * n as u64) & !x & HI
}

/// Returns the index of the first byte of `s` for which `byte` is true.
/// Whole words for which `word` is zero are skipped first, so `word` must be
/// nonzero whenever `byte` is true for some byte of the word.
#[inline(always)]
fn find(s: &[u8], word: impl Fn(u64) -> u64, byte: impl Fn(u8) -> bool) -> Option<usize> {
    let mut offset = 0;
    for chunk in s.chunks_exact(8) {
        if word(u64::from_le_bytes(chunk.try_into().unwrap())) != 0 {
            break;
        }
        offset += 8;
    }
    s[offset..].iter().position(|&c| byte(c)).map(|i| offset + i)
}

/// Returns the index of the first '\n', '\r' or NUL in `s`, or `s.len()`.
pub fn find_first_terminator(s: &[u8]) -> usize {
    find(s, |x| has_zero(x) | has_byte(x, b'\n') | has_byte(x, b'\r'), is_terminator)
        .unwrap_or(s.len())
}

#[inline]
fn find_semicolon(s: &[u8]) -> Option<usize> {
    find(s, |x| has_byte(x, b';'), |c| c == b';')
}

/// Returns `end` lowered past any trailing whitespace, but not below `start`.
#[inline]
fn trim_end(s: &[u8], start: usize, mut end: usize) -> usize {
    while end > start && is_whitespace(s[end - 1]) {
        end -= 1;
    }
    end
}

/// A token found by `parse_token`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// The token, without surrounding whitespace.
    pub token: Range<usize>,
    /// Where parsing stopped: at the first ';' or '=' after the token, or at
    /// the end.
    pub next: usize,
}

/// Parses a cookie name or attribute name from `s[it..end]`: skips leading
/// whitespace, reads up to the first ';' or '=', and trims trailing
/// whitespace. Returns `None` if there is nothing but whitespace.
pub fn parse_token(s: &[u8], it: usize, end: usize) -> Option<Token> {
    let start = it + s[it..end].iter().position(|&c| !is_whitespace(c))?;
    let next =
        start + s[start..end].iter().position(|&c| c == b';' || c == b'=').unwrap_or(end - start);
    // s[start] is not whitespace, so a nonempty token keeps at least it.
    Some(Token { token: start..trim_end(s, start, next), next })
}

/// A value found by `parse_value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    /// The value, without surrounding whitespace.
    pub value: Range<usize>,
    /// Where parsing stopped: at the first ';' after the value, or at the end.
    pub next: usize,
}

/// Parses a cookie value or attribute value from `s[it..end]`: skips leading
/// whitespace, reads up to the first ';' ('=' is allowed), and trims trailing
/// whitespace.
pub fn parse_value(s: &[u8], it: usize, end: usize) -> Value {
    let start = it + s[it..end].iter().position(|&c| !is_whitespace(c)).unwrap_or(end - it);
    let next = start + find_semicolon(&s[start..end]).unwrap_or(end - start);
    Value { value: start..trim_end(s, start, next), next }
}

/// `ParsedCookie::ParseTokenString()`: the token at the start of `s`, ignoring
/// anything from the first terminator on. Empty if there is none.
pub fn parse_token_string(s: &[u8]) -> Range<usize> {
    let end = find_first_terminator(s);
    parse_token(s, 0, end).map_or(0..0, |t| t.token)
}

/// `ParsedCookie::ParseValueString()`: the value at the start of `s`,
/// ignoring anything from the first terminator on.
pub fn parse_value_string(s: &[u8]) -> Range<usize> {
    parse_value(s, 0, find_first_terminator(s)).value
}

/// Whether `name` matches
/// `cookie-name = *( %x20-3A / %x3C / %x3E-7E / %x80-FF )`,
/// that is, has no control characters, ';' or '='. This is wider than the
/// RFC 6265bis section 4.1.1 grammar, but allowed by its section 5.2 (see
/// https://crbug.com/238041).
pub fn is_valid_cookie_name(name: &[u8]) -> bool {
    !name.iter().any(|&c| is_control(c) || c == b';' || c == b'=')
}

/// Whether `value` matches `cookie-value = *( %x20-3A / %x3C-7E / %x80-FF )`,
/// that is, has no control characters or ';'. Attribute values have the same
/// restriction.
pub fn is_valid_cookie_value(value: &[u8]) -> bool {
    find(value, |x| has_less(x, 0x20) | has_byte(x, 0x7f) | has_byte(x, b';'), is_invalid_in_value)
        .is_none()
}

/// `ParsedCookie::IsValidCookieNameValuePair()`.
pub fn validate_name_value_pair(name: &[u8], value: &[u8]) -> Exclusion {
    if name.is_empty() && value.is_empty() {
        return Exclusion::NoCookieContent;
    }
    // Both lengths come from slices in one address space, so their sum
    // cannot overflow.
    if name.len() + value.len() > MAX_NAME_PLUS_VALUE_SIZE {
        return Exclusion::NameValuePairExceedsMaxSize;
    }
    if !is_valid_cookie_name(name) || !is_valid_cookie_value(value) {
        return Exclusion::DisallowedCharacter;
    }
    Exclusion::None
}

/// The parse type, for metrics, of a cookie's first pair. `had_separator`
/// is whether there was an '=' between the name and the value.
pub fn nameless_type(name: &[u8], value: &[u8], had_separator: bool) -> Option<NamelessType> {
    if !name.is_empty() {
        return None;
    }
    Some(if had_separator {
        if value.contains(&b'=') {
            NamelessType::NamelessWithAmbiguousValue
        } else {
            NamelessType::EqualsPrecedingToken
        }
    } else if attribute_for_name(value) != Attribute::Other {
        NamelessType::BareTokenMatchingAttributeName
    } else {
        NamelessType::BareToken
    })
}

/// One name/value pair kept by `parse_cookie_line`, as ranges of its input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    pub name: Range<usize>,
    pub value: Range<usize>,
    /// For attributes, which one the name is, ignoring case. The caller
    /// stores attribute names lowercased. Always `Other` for the first pair.
    pub attribute: Attribute,
}

/// The result of `parse_cookie_line`, apart from the pairs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// `None` when the cookie is valid. Otherwise no pairs were kept.
    pub exclusion: Exclusion,
    /// Some attribute was dropped for having a value longer than
    /// `MAX_ATTRIBUTE_VALUE_SIZE`. Can be set together with an exclusion.
    pub attribute_value_too_large: bool,
    /// Set from the first pair, if it was valid. Like in the previous
    /// implementation, it stays set when a later attribute excludes the
    /// cookie.
    pub nameless_type: Option<NamelessType>,
    /// The number of pairs kept, including the name/value pair.
    pub num_pairs: usize,
}

/// Parses a cookie line such as "BLAH=1; path=/; domain=.google.com" and
/// calls `emit` with each pair to keep, in order. If the outcome has an
/// exclusion, the caller must discard the pairs emitted so far.
pub fn parse_cookie_line(line: &[u8], mut emit: impl FnMut(usize, Pair)) -> Outcome {
    let mut outcome = Outcome {
        exclusion: Exclusion::None,
        attribute_value_too_large: false,
        nameless_type: None,
        num_pairs: 0,
    };
    let fail = |mut outcome: Outcome, exclusion| {
        outcome.exclusion = exclusion;
        outcome.num_pairs = 0;
        outcome
    };

    let end = find_first_terminator(line);
    // Block cookies that would be truncated by control characters.
    if end < line.len() {
        return fail(outcome, Exclusion::DisallowedCharacter);
    }
    if end == 0 {
        return fail(outcome, Exclusion::NoCookieContent);
    }

    let mut it = 0;
    let mut pair_num = 0usize;
    while it != end {
        let first = pair_num == 0;
        let token = match parse_token(line, it, end) {
            Some(t) => {
                it = t.next;
                t.token
            }
            // Nothing but whitespace left. The first pair then gets parsed as
            // a value, from the very start.
            None if first => {
                it = end;
                0..0
            }
            None => break,
        };

        let mut had_separator = false;
        let name = if it == end || line[it] != b'=' {
            if first {
                // A first pair without '=' is a value with an empty name
                // (Mozilla bug 169091): "AAA" and "AAA=10" are 2 different
                // cookies. Rewind and parse the token as the value.
                it = token.start;
                0..0
            } else {
                // A later one is an attribute name with an empty value, as in
                // "secure;".
                token
            }
        } else {
            it += 1; // Skip past the '='.
            had_separator = true;
            token
        };

        let v = parse_value(line, it, end);
        it = v.next;
        let value = v.value;
        let (name_bytes, value_bytes) = (&line[name.clone()], &line[value.clone()]);

        let mut attribute = Attribute::Other;
        let mut keep = true;
        if first {
            let exclusion = validate_name_value_pair(name_bytes, value_bytes);
            if exclusion != Exclusion::None {
                return fail(outcome, exclusion);
            }
            outcome.nameless_type = nameless_type(name_bytes, value_bytes, had_separator);
        } else {
            // Attribute names have the same character set limits as cookie
            // names, and attribute values the same as cookie values.
            // Lowercasing the name (RFC 2109: attribute names are
            // case-insensitive) cannot change whether it is valid.
            if !is_valid_cookie_name(name_bytes) || !is_valid_cookie_value(value_bytes) {
                return fail(outcome, Exclusion::DisallowedCharacter);
            }
            if value_bytes.len() > MAX_ATTRIBUTE_VALUE_SIZE {
                outcome.attribute_value_too_large = true;
                keep = false;
            } else {
                attribute = attribute_for_name(name_bytes);
            }
        }

        if keep {
            emit(outcome.num_pairs, Pair { name, value, attribute });
            outcome.num_pairs += 1;
        }

        // Skip the ';' that ended the value, if any.
        if it != end {
            it += 1;
        }
        pair_num += 1;
    }
    outcome
}

/// Updates attribute indexes after the pair at `removed` (never 0) was
/// erased: an index equal to it becomes 0 (unset) and later ones shift down.
pub fn remove_attribute_index(indexes: &mut [usize], removed: usize) {
    debug_assert_ne!(removed, 0);
    for index in indexes {
        if *index == removed {
            *index = 0;
        } else if *index > removed {
            *index -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> (Outcome, Vec<(String, String, Attribute)>) {
        let mut pairs = Vec::new();
        let outcome = parse_cookie_line(line.as_bytes(), |i, p| {
            assert_eq!(i, pairs.len());
            let name = &line[p.name];
            pairs.push((
                if i == 0 { name.to_string() } else { name.to_ascii_lowercase() },
                line[p.value].to_string(),
                p.attribute,
            ))
        });
        if outcome.exclusion != Exclusion::None {
            pairs.clear();
        }
        assert_eq!(outcome.num_pairs, pairs.len());
        (outcome, pairs)
    }

    fn pairs(line: &str) -> Vec<(String, String)> {
        let (outcome, pairs) = parse(line);
        assert_eq!(outcome.exclusion, Exclusion::None, "{line:?}");
        pairs.into_iter().map(|(n, v, _)| (n, v)).collect()
    }

    fn p(n: &str, v: &str) -> (String, String) {
        (n.to_string(), v.to_string())
    }

    fn exclusion(line: &str) -> Exclusion {
        parse(line).0.exclusion
    }

    #[test]
    fn basic() {
        assert_eq!(
            pairs("a=b; path=/; DOMAIN=.example.com; Secure"),
            [p("a", "b"), p("path", "/"), p("domain", ".example.com"), p("secure", "")]
        );
        let (_, all) = parse("a=b; path=/; DOMAIN=x; Secure; foo=bar");
        let attrs: Vec<_> = all.iter().map(|x| x.2).collect();
        assert_eq!(
            attrs,
            [
                Attribute::Other,
                Attribute::Path,
                Attribute::Domain,
                Attribute::Secure,
                Attribute::Other
            ]
        );
    }

    #[test]
    fn whitespace_and_separators() {
        assert_eq!(pairs("  A  =  B  ;  path = /x y ;"), [p("A", "B"), p("path", "/x y")]);
        assert_eq!(pairs("\tA\t=\tB=C\t"), [p("A", "B=C")]);
        assert_eq!(pairs("a=b;;;secure"), [p("a", "b"), p("", ""), p("", ""), p("secure", "")]);
        assert_eq!(pairs("a=b; =x"), [p("a", "b"), p("", "x")]);
        assert_eq!(pairs("a=b;  "), [p("a", "b")]);
        assert_eq!(pairs("a=; path"), [p("a", ""), p("path", "")]);
    }

    #[test]
    fn nameless() {
        let (o, ps) = parse("BLAH");
        assert_eq!(ps[0].0, "");
        assert_eq!(ps[0].1, "BLAH");
        assert_eq!(o.nameless_type, Some(NamelessType::BareToken));
        assert_eq!(
            parse("  Secure ").0.nameless_type,
            Some(NamelessType::BareTokenMatchingAttributeName)
        );
        assert_eq!(parse("=foo").0.nameless_type, Some(NamelessType::EqualsPrecedingToken));
        assert_eq!(
            parse(" = foo=bar").0.nameless_type,
            Some(NamelessType::NamelessWithAmbiguousValue)
        );
        assert_eq!(parse("a=foo").0.nameless_type, None);
        // A value with spaces inside parses as one value.
        assert_eq!(pairs("a b c; path=/"), [p("", "a b c"), p("path", "/")]);
    }

    #[test]
    fn exclusions() {
        assert_eq!(exclusion(""), Exclusion::NoCookieContent);
        assert_eq!(exclusion("   "), Exclusion::NoCookieContent);
        assert_eq!(exclusion("="), Exclusion::NoCookieContent);
        assert_eq!(exclusion(";"), Exclusion::NoCookieContent);
        assert_eq!(exclusion("a=b\r\n"), Exclusion::DisallowedCharacter);
        assert_eq!(exclusion("a=b\0c"), Exclusion::DisallowedCharacter);
        assert_eq!(exclusion("a\x01=b"), Exclusion::DisallowedCharacter);
        assert_eq!(exclusion("a=b\x7f"), Exclusion::DisallowedCharacter);
        assert_eq!(exclusion("a=b; pa\x01th=/"), Exclusion::DisallowedCharacter);
        assert_eq!(exclusion("a=b; path=/\x1f"), Exclusion::DisallowedCharacter);
        let big = "x".repeat(4096);
        assert_eq!(exclusion(&format!("{big}=")), Exclusion::None);
        assert_eq!(exclusion(&format!("{big}=y")), Exclusion::NameValuePairExceedsMaxSize);
        // High bytes are allowed.
        assert_eq!(pairs("a=\u{e9}"), [p("a", "\u{e9}")]);
    }

    #[test]
    fn oversized_attribute_value_is_dropped() {
        let line = format!("a=b; path={}; secure", "/".repeat(1025));
        let (o, ps) = parse(&line);
        assert_eq!(o.exclusion, Exclusion::None);
        assert!(o.attribute_value_too_large);
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[1].2, Attribute::Secure);
        let line = format!("a=b; path={}", "/".repeat(1024));
        assert!(!parse(&line).0.attribute_value_too_large);
        // The warning survives a later exclusion.
        let line = format!("a=b; path={}; x=\x01", "/".repeat(1025));
        let (o, _) = parse(&line);
        assert_eq!(o.exclusion, Exclusion::DisallowedCharacter);
        assert!(o.attribute_value_too_large);
    }

    #[test]
    fn token_and_value_strings() {
        let s = |r: Range<usize>, t: &'static str| &t[r];
        let t = "  name \t= v";
        assert_eq!(s(parse_token_string(t.as_bytes()), t), "name");
        let t = "  \t ";
        assert_eq!(s(parse_token_string(t.as_bytes()), t), "");
        let t = "a b\r\nc";
        assert_eq!(s(parse_token_string(t.as_bytes()), t), "a b");
        let t = " v=1 ; x";
        assert_eq!(s(parse_value_string(t.as_bytes()), t), "v=1");
        let t = "  ";
        assert_eq!(s(parse_value_string(t.as_bytes()), t), "");
        let t = "abc\ndef";
        assert_eq!(s(parse_value_string(t.as_bytes()), t), "abc");
    }

    #[test]
    fn validators() {
        assert!(is_valid_cookie_name(b"a b\x80\xff"));
        assert!(!is_valid_cookie_name(b"a=b"));
        assert!(!is_valid_cookie_name(b"a;b"));
        assert!(!is_valid_cookie_name(b"a\tb"));
        assert!(is_valid_cookie_value(b"a=b"));
        assert!(!is_valid_cookie_value(b"a;b"));
        assert_eq!(validate_name_value_pair(b"", b""), Exclusion::NoCookieContent);
        assert_eq!(validate_name_value_pair(b"a", b"\n"), Exclusion::DisallowedCharacter);
    }

    #[test]
    fn attribute_names() {
        assert_eq!(attribute_for_name(b"Max-Age"), Attribute::MaxAge);
        assert_eq!(attribute_for_name(b"PARTITIONED"), Attribute::Partitioned);
        assert_eq!(attribute_for_name(b"paths"), Attribute::Other);
        assert_eq!(attribute_for_name(b""), Attribute::Other);
        assert_eq!(attribute_for_name(b"Pat\xc8"), Attribute::Other);
        for (i, name) in ATTRIBUTE_NAMES.iter().enumerate() {
            assert_eq!(attribute_for_name(name) as usize, i);
            assert_eq!(attribute_for_name(&name.to_ascii_uppercase()) as usize, i);
        }
    }

    #[test]
    fn word_scans_match_byte_scans() {
        // Every byte value at every position of words and tails, next to
        // both low and high bytes (which could cause borrows).
        for len in [1usize, 7, 8, 9, 16, 17, 31] {
            for pos in 0..len {
                for b in 0..=255u8 {
                    for fill in [b'a', 0xff, 0x80, 0x21] {
                        let mut v = vec![fill; len];
                        v[pos] = b;
                        let term = if is_terminator(b) { pos } else { len };
                        assert_eq!(find_first_terminator(&v), term);
                        assert_eq!(find_semicolon(&v), (b == b';').then_some(pos));
                        assert_eq!(is_valid_cookie_value(&v), !is_invalid_in_value(b));
                    }
                }
            }
        }
    }

    #[test]
    fn remove_index() {
        let mut idx = [0, 1, 2, 3, 0];
        remove_attribute_index(&mut idx, 2);
        assert_eq!(idx, [0, 1, 0, 2, 0]);
    }
}
