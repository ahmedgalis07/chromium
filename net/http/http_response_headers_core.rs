// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of the parsing, lookup and rewriting logic behind
//! `net/http/http_response_headers.h`.
//!
//! This module has no FFI dependencies so that it can be unit tested on its
//! own. The `cxx` bridge in `http_response_headers_rust.rs` exposes it to C++.
//!
//! C++ keeps ownership of the normalized header block (`raw_headers_`) and of
//! the index into it (`parsed_`). This module only reads those, reports byte
//! offsets, and rewrites header blocks into buffers that C++ hands it, so it
//! never allocates except for very large `Update()` merges.
//!
//! The header block format is the one `HttpResponseHeaders` has always used:
//! a normalized status line, a NUL, then NUL-terminated header lines, then a
//! final NUL. Behavior is byte-for-byte identical to the previous C++
//! implementation, including `HttpUtil::HeadersIterator` and
//! `HttpUtil::ValuesIterator` semantics, which are reimplemented here without
//! changing `HttpUtil` itself.

/// One entry of `HttpResponseHeaders::parsed_`: byte offsets into the header
/// block. A header whose value contains unquoted commas gets one entry per
/// value; every entry after the first is a "continuation" with an empty name
/// range.
///
/// `#[repr(C)]` so the cxx bridge can view the C++ vector as a slice of these.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub name_begin: u32,
    pub name_end: u32,
    pub value_begin: u32,
    pub value_end: u32,
}

impl Entry {
    #[inline(always)]
    pub fn is_continuation(&self) -> bool {
        self.name_begin == self.name_end
    }
    #[inline(always)]
    fn name<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        &raw[self.name_begin as usize..self.name_end as usize]
    }
    #[inline(always)]
    fn value<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        &raw[self.value_begin as usize..self.value_end as usize]
    }
}

// ---------------------------------------------------------------------------
// Byte helpers.

/// `HttpUtil::IsLWS()`.
#[inline(always)]
fn is_lws(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// `HttpUtil::IsTokenChar()`: RFC 7230 section 3.2.6.
#[inline(always)]
fn is_token_char(c: u8) -> bool {
    const MASK: [u64; 2] = {
        let mut m = [0u64; 2];
        let mut i = 0x21;
        while i < 0x7f {
            let sep = matches!(
                i as u8,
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
            if !sep {
                m[i / 64] |= 1 << (i % 64);
            }
            i += 1;
        }
        m
    };
    c < 128 && (MASK[(c >> 6) as usize] >> (c & 63)) & 1 != 0
}

/// `HttpUtil::IsToken()`.
fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&c| is_token_char(c))
}

/// `HttpUtil::TrimLWS()` on offsets into `s`.
#[inline]
fn trim_lws(s: &[u8], mut begin: usize, mut end: usize) -> (usize, usize) {
    while begin < end && is_lws(s[begin]) {
        begin += 1;
    }
    while begin < end && is_lws(s[end - 1]) {
        end -= 1;
    }
    (begin, end)
}

// SWAR ("SIMD within a register") scans, 8 bytes at a time. Header blocks are
// mostly long runs of ordinary bytes between a few delimiters, so these skip
// most of the data a word at a time.
const LO: u64 = 0x0101_0101_0101_0101;
const HI: u64 = 0x8080_8080_8080_8080;

#[inline(always)]
const fn has_zero(x: u64) -> u64 {
    x.wrapping_sub(LO) & !x & HI
}

#[inline(always)]
const fn has_byte(x: u64, b: u8) -> u64 {
    has_zero(x ^ (LO * b as u64))
}

/// Returns the index of the first byte of `s` for which `byte` is true. Whole
/// words for which `word` is zero are skipped first, so `word` must be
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

#[inline]
fn find_byte(s: &[u8], b: u8) -> Option<usize> {
    find(s, |x| has_byte(x, b), |c| c == b)
}

#[inline]
fn find_comma_or_quote(s: &[u8]) -> Option<usize> {
    find(s, |x| has_byte(x, b',') | has_byte(x, b'"'), |c| c == b',' || c == b'"')
}

/// Like `find_byte()`, but for the first non-zero byte.
#[inline]
fn find_nonzero(s: &[u8]) -> Option<usize> {
    find(s, |x| (x != 0) as u64, |c| c != 0)
}

/// Lowercases the ASCII letters among the 8 bytes of `x`, leaving every other
/// byte (including non-ASCII ones) unchanged.
#[inline(always)]
const fn lower8(x: u64) -> u64 {
    const L: u64 = 0x0101_0101_0101_0101;
    let low7 = x & (L * 0x7f);
    // Bit 7 of each byte is set iff its low 7 bits are >= 'A', and >= 'Z' + 1.
    let ge_a = low7 + L * (0x80 - b'A' as u64);
    let gt_z = low7 + L * (0x80 - b'Z' as u64 - 1);
    let is_upper = (ge_a ^ gt_z) & !x & (L * 0x80);
    x | (is_upper >> 2)
}

#[inline(always)]
fn load8(s: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(s[i..i + 8].try_into().unwrap())
}

/// Whether `a` and `b` are equal ignoring ASCII case, 8 bytes at a time.
/// Header names are compared on every lookup, and this was most of the cost.
#[inline(always)]
fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    if n < 8 {
        if n < 4 {
            return a.eq_ignore_ascii_case(b);
        }
        // Two overlapping 4-byte loads, compared as one word.
        let load = |s: &[u8]| {
            let lo = u32::from_le_bytes(s[..4].try_into().unwrap()) as u64;
            let hi = u32::from_le_bytes(s[n - 4..].try_into().unwrap()) as u64;
            lo | (hi << 32)
        };
        return lower8(load(a)) == lower8(load(b));
    }
    let mut i = 0;
    while i + 8 < n {
        if lower8(load8(a, i)) != lower8(load8(b, i)) {
            return false;
        }
        i += 8;
    }
    // The last 8 bytes, overlapping the previous word if `n` is not a
    // multiple of 8.
    lower8(load8(a, n - 8)) == lower8(load8(b, n - 8))
}

#[inline(always)]
fn starts_with_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && eq_ci(&s[..prefix.len()], prefix)
}

// ---------------------------------------------------------------------------
// Status line.

/// `HttpResponseHeaders::ParseVersion()`: "HTTP/D.D" at the start of `line`,
/// case-insensitive "http", or `None` (the C++ `HttpVersion(0, 0)`).
pub fn parse_version(line: &[u8]) -> Option<(u16, u16)> {
    if !starts_with_ci(line, b"http") {
        return None;
    }
    if line.get(4) != Some(&b'/') {
        return None;
    }
    // The first '.' at or after the '/', as `line.find('.', 4)`.
    let dot = 4 + find_byte(&line[4..], b'.')?;
    if dot + 1 == line.len() {
        return None;
    }
    let (major, minor) = (line[5], line[dot + 1]);
    if !major.is_ascii_digit() || !minor.is_ascii_digit() {
        return None;
    }
    Some(((major - b'0') as u16, (minor - b'0') as u16))
}

/// The pieces of a normalized status line after "HTTP/x.y". The normalized
/// line is "HTTP/x.y" followed by:
///  - `MissingStatus`: " 200 OK".
///  - `MissingCode`: " 200".
///  - `Code`: " " + `code` + (" " + `text` unless `text` is empty).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusKind {
    MissingStatus,
    MissingCode,
    Code,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub kind: StatusKind,
    pub response_code: i32,
    /// Byte ranges into the input; empty unless `kind` is `Code`.
    pub code: (usize, usize),
    pub text: (usize, usize),
}

/// The anonymous-namespace `ParseStatus()`: the part of a status line after
/// the version. Only spaces (not tabs) are skipped and trimmed, for
/// compatibility. Overlarge codes are clamped to `i32::MAX`, as
/// `base::StringToInt()` does.
pub fn parse_status(status: &[u8], offset: usize) -> Status {
    let mut p = status.iter().position(|&c| c != b' ').unwrap_or(status.len());
    let code_begin = p;
    let mut code: i64 = 0;
    while p < status.len() && status[p].is_ascii_digit() {
        code = (code * 10 + (status[p] - b'0') as i64).min(i32::MAX as i64);
        p += 1;
    }
    if p == code_begin {
        return Status {
            kind: StatusKind::MissingCode,
            response_code: 200,
            code: (0, 0),
            text: (0, 0),
        };
    }
    let code_end = p;
    while p < status.len() && status[p] == b' ' {
        p += 1;
    }
    let mut end = status.len();
    while end > p && status[end - 1] == b' ' {
        end -= 1;
    }
    Status {
        kind: StatusKind::Code,
        response_code: code as i32,
        code: (offset + code_begin, offset + code_end),
        text: (offset + p, offset + end),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusLine {
    /// The normalized version: one of 0.9, 1.0, 1.1 or 2.0.
    pub version: (u16, u16),
    /// Ranges are into `line`.
    pub status: Status,
}

/// `HttpResponseHeaders::ParseStatusLine()`. `has_headers` says whether
/// anything follows the status line; an "HTTP/0.9" line is only taken as
/// HTTP/0.9 when nothing does.
pub fn parse_status_line(line: &[u8], has_headers: bool) -> StatusLine {
    let parsed = parse_version(line);
    let version = match parsed {
        Some((0, 9)) if !has_headers => (0, 9),
        Some((2, 0)) => (2, 0),
        Some(v) if v >= (1, 1) => (1, 1),
        _ => (1, 0),
    };
    let status = match find_byte(line, b' ') {
        None => Status {
            kind: StatusKind::MissingStatus,
            response_code: 200,
            code: (0, 0),
            text: (0, 0),
        },
        Some(space) => parse_status(&line[space + 1..], space + 1),
    };
    StatusLine { version, status }
}

// ---------------------------------------------------------------------------
// Indexing (building `parsed_`).

/// `HttpUtil::IsNonCoalescingHeader()`: headers whose values may contain
/// commas that do not separate values. Every name has a distinct length, so
/// this is one length switch and one comparison.
pub fn is_non_coalescing_header(name: &[u8]) -> bool {
    let candidate: &[u8] = match name.len() {
        4 => b"date",
        7 => b"expires",
        8 => b"location",
        10 => b"set-cookie",
        11 => b"retry-after",
        13 => b"last-modified",
        16 => b"www-authenticate",
        18 => b"proxy-authenticate",
        25 => b"strict-transport-security",
        _ => return false,
    };
    eq_ci(name, candidate)
}

#[inline(always)]
fn to_u32(x: usize) -> u32 {
    // C++ checks that the header block fits in 32 bits before indexing it.
    debug_assert!(x <= u32::MAX as usize);
    x as u32
}

/// `HttpResponseHeaders::AddHeaderContainingCommas()`: emits the entries for
/// one header whose (already trimmed) value is `raw[values_begin..values_end]`.
/// Unless the value is empty or the header is non-coalescing, the value is
/// split at commas outside double quotes (with backslash escapes inside
/// quotes), each piece trimmed of LWS, as `HttpUtil::ValuesIterator` with
/// empty values kept.
pub fn add_header(
    raw: &[u8],
    name_begin: usize,
    name_end: usize,
    values_begin: usize,
    values_end: usize,
    emit: &mut impl FnMut(Entry),
) {
    let values = &raw[values_begin..values_end];
    if values.is_empty()
        || find_comma_or_quote(values).is_none()
        || is_non_coalescing_header(&raw[name_begin..name_end])
    {
        emit(Entry {
            name_begin: to_u32(name_begin),
            name_end: to_u32(name_end),
            value_begin: to_u32(values_begin),
            value_end: to_u32(values_end),
        });
        return;
    }
    let (mut nb, mut ne) = (to_u32(name_begin), to_u32(name_end));
    let mut start = 0;
    loop {
        // Find the end of this value: the first comma outside quotes.
        let mut p = start;
        let mut in_quote = false;
        let mut in_escape = false;
        while p < values.len() {
            if !in_quote {
                match find_comma_or_quote(&values[p..]) {
                    None => {
                        p = values.len();
                        break;
                    }
                    Some(i) => p += i,
                }
                if values[p] == b',' {
                    break;
                }
                in_quote = true;
            } else if in_escape {
                in_escape = false;
            } else if values[p] == b'\\' {
                in_escape = true;
            } else if values[p] == b'"' {
                in_quote = false;
            }
            p += 1;
        }
        let (b, e) = trim_lws(values, start, p);
        emit(Entry {
            name_begin: nb,
            name_end: ne,
            value_begin: to_u32(values_begin + b),
            value_end: to_u32(values_begin + e),
        });
        // Later values are continuations of this header.
        nb = to_u32(values_end);
        ne = nb;
        if p >= values.len() {
            break;
        }
        start = p + 1;
    }
}

/// Indexes the header lines of `raw[start..]`, as `HttpResponseHeaders::
/// Parse()` does with `HttpUtil::HeadersIterator`: lines are NUL-separated,
/// empty lines are skipped, and so are lines without a colon, with an empty
/// name, with a name starting with LWS, or with a name that is not a token
/// once trailing LWS is trimmed. Values are trimmed of LWS.
pub fn index_headers(raw: &[u8], start: usize, emit: &mut impl FnMut(Entry)) {
    let mut pos = start;
    while pos < raw.len() {
        // Skip empty lines.
        match find_nonzero(&raw[pos..]) {
            None => return,
            Some(i) => pos += i,
        }
        let line_begin = pos;
        let line_end = find_byte(&raw[pos..], 0).map_or(raw.len(), |i| pos + i);
        pos = line_end;
        let line = &raw[line_begin..line_end];
        let Some(colon) = find_byte(line, b':') else { continue };
        if colon == 0 || is_lws(line[0]) {
            continue;
        }
        let (_, name_end) = trim_lws(line, 0, colon);
        if !is_token(&line[..name_end]) {
            continue;
        }
        let (vb, ve) = trim_lws(line, colon + 1, line.len());
        add_header(raw, line_begin, line_begin + name_end, line_begin + vb, line_begin + ve, emit);
    }
}

/// Indexes a header block written by `HttpResponseHeaders::Builder`: from
/// `start`, one "name:value\0" line per element of `colons`, which holds the
/// offset of each line's colon (names are not parsed, since they can be any
/// string the caller passed). Values are trimmed of LWS.
pub fn index_built_headers(raw: &[u8], start: usize, colons: &[u32], emit: &mut impl FnMut(Entry)) {
    let mut line_begin = start;
    for &colon in colons {
        let colon = colon as usize;
        let line_end = colon + 1 + find_byte(&raw[colon + 1..], 0).unwrap_or(raw.len() - colon - 1);
        let (vb, ve) = trim_lws(raw, colon + 1, line_end);
        add_header(raw, line_begin, colon, vb, ve, emit);
        line_begin = line_end + 1;
    }
}

// ---------------------------------------------------------------------------
// Lookups.

/// `HttpResponseHeaders::FindHeader()`: the first non-continuation entry at
/// or after `from` whose name equals `name`, ignoring ASCII case.
pub fn find_header(raw: &[u8], parsed: &[Entry], from: usize, name: &[u8]) -> Option<usize> {
    let len = name.len() as u32;
    let start = from.min(parsed.len());
    // Lengths first: most entries differ in length, so the loop rarely
    // touches the header bytes. Continuations have length 0, and an empty
    // `name` never matches since header names are never empty.
    if len == 0 {
        return None;
    }
    parsed[start..]
        .iter()
        .position(|e| e.name_end.wrapping_sub(e.name_begin) == len && eq_ci(e.name(raw), name))
        .map(|i| start + i)
}

/// Every value of header `name`, in order, as repeated calls to
/// `HttpResponseHeaders::EnumerateHeader()` from an iterator of 0 return.
pub fn header_values<'a>(
    raw: &'a [u8],
    parsed: &'a [Entry],
    name: &'a [u8],
) -> impl Iterator<Item = &'a [u8]> + 'a {
    // The index of the next entry to return, if it is part of a matching
    // header; otherwise the index to search for the next match from.
    let mut next = 0;
    let mut in_match = false;
    std::iter::from_fn(move || {
        if !in_match || next >= parsed.len() || !parsed[next].is_continuation() {
            next = find_header(raw, parsed, next, name)?;
            in_match = true;
        }
        let e = parsed[next];
        next += 1;
        Some(e.value(raw))
    })
}

/// `HttpResponseHeaders::GetNormalizedHeader()`: every value of `name`
/// joined with ", ", where each header's own comma-split values are kept as
/// they were in the block (from its first value to its last). Writes into
/// `out` if it fits, and returns the size needed, or `None` if there is no
/// such header.
pub fn normalized_header(
    raw: &[u8],
    parsed: &[Entry],
    name: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let mut i = find_header(raw, parsed, 0, name)?;
    let mut w = 0;
    let mut first = true;
    loop {
        if !first {
            w = put(out, w, b", ");
        }
        first = false;
        let begin = parsed[i].value_begin as usize;
        let mut end = parsed[i].value_end as usize;
        i += 1;
        while i < parsed.len() && parsed[i].is_continuation() {
            end = parsed[i].value_end as usize;
            i += 1;
        }
        w = put(out, w, &raw[begin..end]);
        match find_header(raw, parsed, i, name) {
            Some(next) => i = next,
            None => return Some(w),
        }
    }
}

/// `HttpResponseHeaders::HasHeaderValue()`.
pub fn has_header_value(raw: &[u8], parsed: &[Entry], name: &[u8], value: &[u8]) -> bool {
    header_values(raw, parsed, name).any(|v| eq_ci(v, value))
}

/// `TimeDelta::FiniteMax().InSeconds()`.
pub const MAX_SECONDS: i64 = (i64::MAX - 1) / 1_000_000;

/// `HttpResponseHeaders::ParseSeconds()`: 1*DIGIT with surrounding spaces,
/// saturating at `MAX_SECONDS`.
pub fn parse_seconds(value: &[u8]) -> Option<i64> {
    let b = value.iter().position(|&c| c != b' ')?;
    let e = value.iter().rposition(|&c| c != b' ').unwrap() + 1;
    let digits = &value[b..e];
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut n: i64 = 0;
    for &c in digits {
        n = n.saturating_mul(10).saturating_add((c - b'0') as i64);
    }
    Some(n.min(MAX_SECONDS))
}

/// The Cache-Control (and Pragma) facts that freshness depends on: the
/// results of `HasCacheRestriction()`, `ParseCacheControlDirectivesFor
/// Freshness()` and `HasHeaderValue("pragma", "no-cache")`, in one pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheControl {
    pub has_restriction: bool,
    pub immutable: bool,
    pub must_revalidate: bool,
    pub max_age: Option<i64>,
    pub stale_while_revalidate: Option<i64>,
    pub pragma_no_cache: bool,
}

const MAX_AGE: &[u8] = b"max-age=";
const STALE_WHILE_REVALIDATE: &[u8] = b"stale-while-revalidate=";

pub fn cache_control(raw: &[u8], parsed: &[Entry]) -> CacheControl {
    let mut cc = CacheControl::default();
    for v in header_values(raw, parsed, b"cache-control") {
        if eq_ci(v, b"no-cache") || eq_ci(v, b"no-store") {
            cc.has_restriction = true;
        } else if eq_ci(v, b"immutable") {
            cc.immutable = true;
        } else if eq_ci(v, b"must-revalidate") {
            cc.must_revalidate = true;
        } else if starts_with_ci(v, MAX_AGE) {
            if cc.max_age.is_none() {
                cc.max_age = parse_seconds(&v[MAX_AGE.len()..]);
            }
        } else if starts_with_ci(v, STALE_WHILE_REVALIDATE) {
            if cc.stale_while_revalidate.is_none() {
                cc.stale_while_revalidate = parse_seconds(&v[STALE_WHILE_REVALIDATE.len()..]);
            }
        }
    }
    cc.pragma_no_cache = has_header_value(raw, parsed, b"pragma", b"no-cache");
    cc
}

/// `HttpResponseHeaders::GetCacheControlHeaderValueForTesting()`.
pub fn cache_control_seconds(raw: &[u8], parsed: &[Entry], directive: &[u8]) -> Option<i64> {
    header_values(raw, parsed, b"cache-control")
        .filter(|v| starts_with_ci(v, directive))
        .find_map(|v| parse_seconds(&v[directive.len()..]))
}

/// The Age value: 1*DIGIT, saturating at `u32::MAX`, as `ParseUint32()` with
/// `NON_NEGATIVE` and overflow handling in `GetAgeValue()`.
pub fn parse_age(value: &[u8]) -> Option<u32> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut n: u64 = 0;
    for &c in value {
        n = (n * 10 + (c - b'0') as u64).min(u32::MAX as u64 + 1);
    }
    Some(n.min(u32::MAX as u64) as u32)
}

/// `GetInt64HeaderValue()`'s parsing: what `base::StringToInt64()` accepts
/// (an optional '-' and digits, without overflow), minus '+' and negatives.
pub fn parse_non_negative_int64(value: &[u8]) -> Option<i64> {
    let (neg, digits) = match value.first() {
        Some(b'-') => (true, &value[1..]),
        _ => (false, value),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut n: i64 = 0;
    for &c in digits {
        n = n.checked_mul(10)?.checked_add((c - b'0') as i64)?;
    }
    // "-0" parses as 0; any other negative is rejected.
    if neg && n != 0 {
        return None;
    }
    Some(n)
}

/// What the first "keep-alive" or "close" value of Connection, then of
/// Proxy-Connection, says, for `IsKeepAlive()`.
pub fn connection_keep_alive(raw: &[u8], parsed: &[Entry]) -> Option<bool> {
    for header in [&b"connection"[..], b"proxy-connection"] {
        for v in header_values(raw, parsed, header) {
            if eq_ci(v, b"keep-alive") {
                return Some(true);
            }
            if eq_ci(v, b"close") {
                return Some(false);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Header name sets.

/// `ShouldUpdateHeader()`: whether a header from a 304/206 response replaces
/// the cached one.
pub fn should_update_header(name: &[u8]) -> bool {
    const NON_UPDATED: [&[u8]; 19] = [
        b"connection",
        b"proxy-connection",
        b"keep-alive",
        b"www-authenticate",
        b"proxy-authenticate",
        b"proxy-authorization",
        b"te",
        b"trailer",
        b"transfer-encoding",
        b"upgrade",
        b"content-location",
        b"content-md5",
        b"etag",
        b"content-encoding",
        b"content-range",
        b"content-type",
        b"content-length",
        b"x-frame-options",
        b"x-xss-protection",
    ];
    if NON_UPDATED.iter().any(|h| eq_ci(name, h)) {
        return false;
    }
    !(starts_with_ci(name, b"x-content-") || starts_with_ci(name, b"x-webkit-"))
}

const COOKIE_HEADERS: [&[u8]; 3] = [b"set-cookie", b"set-cookie2", b"clear-site-data"];

/// `HttpResponseHeaders::IsCookieResponseHeader()`.
pub fn is_cookie_response_header(name: &[u8]) -> bool {
    COOKIE_HEADERS.iter().any(|h| eq_ci(name, h))
}

/// A set of header names compared ignoring ASCII case, in place of the old
/// `absl::flat_hash_set<std::string>` of lowercased copies. Small sets (the
/// common case) are a linear scan without allocation; large ones are sorted
/// by a case-insensitive hash so that a response with thousands of headers
/// cannot make `Update()` quadratic.
pub struct NameSet<'a> {
    names: Vec<(u64, &'a [u8])>,
    sorted: bool,
}

const LINEAR_LIMIT: usize = 16;

fn hash_ci(s: &[u8]) -> u64 {
    // FNV-1a over lowercased bytes.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &c in s {
        h = (h ^ c.to_ascii_lowercase() as u64).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

impl<'a> NameSet<'a> {
    pub fn new() -> Self {
        NameSet { names: Vec::new(), sorted: false }
    }
    pub fn insert(&mut self, name: &'a [u8]) {
        self.names.push((0, name));
    }
    pub fn finish(&mut self) {
        if self.names.len() > LINEAR_LIMIT {
            for n in self.names.iter_mut() {
                n.0 = hash_ci(n.1);
            }
            self.names.sort_unstable_by_key(|n| n.0);
            self.sorted = true;
        }
    }
    pub fn contains(&self, name: &[u8]) -> bool {
        if !self.sorted {
            return self.names.iter().any(|n| eq_ci(n.1, name));
        }
        let h = hash_ci(name);
        let start = self.names.partition_point(|n| n.0 < h);
        self.names[start..].iter().take_while(|n| n.0 == h).any(|n| eq_ci(n.1, name))
    }
}

// ---------------------------------------------------------------------------
// Rewriting.

/// Calls `f(first, last)` for each header in `parsed`: an entry and the
/// index of its last continuation.
fn for_each_header(parsed: &[Entry], mut f: impl FnMut(usize, usize)) {
    let mut i = 0;
    while i < parsed.len() {
        let mut k = i + 1;
        while k < parsed.len() && parsed[k].is_continuation() {
            k += 1;
        }
        f(i, k - 1);
        i = k;
    }
}

/// The length of the status line, including its NUL.
pub fn status_line_len(raw: &[u8]) -> usize {
    find_byte(raw, 0).map_or(raw.len(), |i| i + 1)
}

/// Writes into `out` from `w`, if it fits, and returns the new `w`. Writers
/// below compute the size they need even when `out` is too small, so callers
/// can size the buffer exactly with a first call on an empty `out`.
#[inline(always)]
fn put(out: &mut [u8], w: usize, s: &[u8]) -> usize {
    if let Some(dst) = out.get_mut(w..w + s.len()) {
        dst.copy_from_slice(s);
    }
    w + s.len()
}

/// `HttpResponseHeaders::MergeWithHeaders()` on the block's own headers,
/// done in place: keeps the status line, then each header whose name is not
/// in `remove`, from the start of its name to the end of its last value,
/// followed by a NUL, then a final NUL. Anything else (trailing LWS, lines
/// that were not headers) is dropped, as before. Returns the new length.
///
/// This only ever moves bytes towards the start of `raw`, so it needs no
/// second buffer.
pub fn remove_headers_in_place(raw: &mut [u8], parsed: &[Entry], remove: &NameSet) -> usize {
    let mut w = status_line_len(raw);
    for_each_header(parsed, |i, k| {
        let (b, e) = (parsed[i].name_begin as usize, parsed[k].value_end as usize);
        if !remove.contains(parsed[i].name(raw)) {
            debug_assert!(w <= b);
            raw.copy_within(b..e, w);
            w += e - b;
            raw[w] = 0;
            w += 1;
        }
    });
    raw[w] = 0;
    w + 1
}

/// `HttpResponseHeaders::Update()`: writes the old status line, then each
/// header of the new block that `should_update_header()`, then each old
/// header not among those names. Returns the size needed.
pub fn merge_update(
    old_raw: &[u8],
    old_parsed: &[Entry],
    new_raw: &[u8],
    new_parsed: &[Entry],
    out: &mut [u8],
) -> usize {
    let mut w = put(out, 0, &old_raw[..status_line_len(old_raw)]);
    let mut updated = NameSet::new();
    for_each_header(new_parsed, |i, k| {
        let name = new_parsed[i].name(new_raw);
        if should_update_header(name) {
            updated.insert(name);
            w = put(
                out,
                w,
                &new_raw[new_parsed[i].name_begin as usize..new_parsed[k].value_end as usize],
            );
            w = put(out, w, b"\0");
        }
    });
    updated.finish();
    for_each_header(old_parsed, |i, k| {
        if !updated.contains(old_parsed[i].name(old_raw)) {
            w = put(
                out,
                w,
                &old_raw[old_parsed[i].name_begin as usize..old_parsed[k].value_end as usize],
            );
            w = put(out, w, b"\0");
        }
    });
    put(out, w, b"\0")
}

/// `HttpResponseHeaders::RemoveHeaderLine()`: rewrites every header as
/// "name: value", dropping those whose name equals `name` (ignoring case) and
/// whose whole value equals `value`. Returns the size needed.
pub fn remove_header_line(
    raw: &[u8],
    parsed: &[Entry],
    name: &[u8],
    value: &[u8],
    out: &mut [u8],
) -> usize {
    let mut w = put(out, 0, &raw[..status_line_len(raw)]);
    for_each_header(parsed, |i, k| {
        let n = parsed[i].name(raw);
        let v = &raw[parsed[i].value_begin as usize..parsed[k].value_end as usize];
        if eq_ci(n, name) && v == value {
            return;
        }
        w = put(out, w, n);
        w = put(out, w, b": ");
        w = put(out, w, v);
        w = put(out, w, b"\0");
    });
    put(out, w, b"\0")
}

/// `PersistOptions` bits, from http_response_headers.h.
pub const PERSIST_SANS_COOKIES: i32 = 1 << 0;
pub const PERSIST_SANS_CHALLENGES: i32 = 1 << 1;
pub const PERSIST_SANS_HOP_BY_HOP: i32 = 1 << 2;
pub const PERSIST_SANS_NON_CACHEABLE: i32 = 1 << 3;
pub const PERSIST_SANS_RANGES: i32 = 1 << 4;
pub const PERSIST_SANS_SECURITY_STATE: i32 = 1 << 5;

/// Adds the names listed in any `cache-control: no-cache="foo, bar"` value,
/// as `AddNonCacheableHeaders()`. The prefix match is case-sensitive, as
/// before.
fn add_non_cacheable_headers<'a>(raw: &'a [u8], parsed: &'a [Entry], set: &mut NameSet<'a>) {
    const PREFIX: &[u8] = b"no-cache=\"";
    for v in header_values(raw, parsed, b"cache-control") {
        if v.len() <= PREFIX.len() || !v.starts_with(PREFIX) || *v.last().unwrap() != b'"' {
            continue;
        }
        for item in v[PREFIX.len()..v.len() - 1].split(|&c| c == b',') {
            let (b, e) = trim_lws(item, 0, item.len());
            if b < e {
                set.insert(&item[b..e]);
            }
        }
    }
}

/// `HttpResponseHeaders::Serialize()` for any option but `PERSIST_RAW`: the
/// status line, then each header not filtered out by `options`, then a final
/// NUL. The result is never longer than `raw`. Returns the size needed.
pub fn serialize(raw: &[u8], parsed: &[Entry], options: i32, out: &mut [u8]) -> usize {
    let mut filter = NameSet::new();
    if options & PERSIST_SANS_NON_CACHEABLE != 0 {
        add_non_cacheable_headers(raw, parsed, &mut filter);
    }
    if options & PERSIST_SANS_COOKIES != 0 {
        COOKIE_HEADERS.iter().for_each(|h| filter.insert(*h));
    }
    if options & PERSIST_SANS_CHALLENGES != 0 {
        filter.insert(b"www-authenticate");
        filter.insert(b"proxy-authenticate");
    }
    if options & PERSIST_SANS_HOP_BY_HOP != 0 {
        for h in [
            &b"connection"[..],
            b"proxy-connection",
            b"keep-alive",
            b"trailer",
            b"transfer-encoding",
            b"upgrade",
        ] {
            filter.insert(h);
        }
    }
    // PERSIST_SANS_RANGES has never filtered anything: the old code added
    // "Content-Range" to a set of lowercased names, so it could never match.
    // Kept as is so cached entries do not change.
    if options & PERSIST_SANS_SECURITY_STATE != 0 {
        filter.insert(b"strict-transport-security");
    }
    filter.finish();

    let mut w = put(out, 0, &raw[..status_line_len(raw)]);
    for_each_header(parsed, |i, k| {
        if !filter.contains(parsed[i].name(raw)) {
            w = put(out, w, &raw[parsed[i].name_begin as usize..parsed[k].value_end as usize]);
            w = put(out, w, b"\0");
        }
    });
    put(out, w, b"\0")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(raw: &[u8], start: usize) -> Vec<Entry> {
        let mut v = Vec::new();
        index_headers(raw, start, &mut |e| v.push(e));
        v
    }

    fn pairs(raw: &[u8], parsed: &[Entry]) -> Vec<(String, String)> {
        parsed
            .iter()
            .map(|e| {
                (
                    String::from_utf8_lossy(e.name(raw)).into_owned(),
                    String::from_utf8_lossy(e.value(raw)).into_owned(),
                )
            })
            .collect()
    }

    fn p(n: &str, v: &str) -> (String, String) {
        (n.to_string(), v.to_string())
    }

    #[test]
    fn version() {
        assert_eq!(parse_version(b"HTTP/1.1 200"), Some((1, 1)));
        assert_eq!(parse_version(b"hTtP/2.0"), Some((2, 0)));
        assert_eq!(parse_version(b"HTTP/1."), None);
        assert_eq!(parse_version(b"HTTP/.1"), None);
        assert_eq!(parse_version(b"HTTP 1.1"), None);
        assert_eq!(parse_version(b"HTTP/12.3"), Some((1, 3)));
        assert_eq!(parse_version(b"HTT"), None);
    }

    #[test]
    fn status_line() {
        let s = parse_status_line(b"HTTP/1.1 404  Not Found  ", true);
        assert_eq!(s.version, (1, 1));
        assert_eq!(s.status.kind, StatusKind::Code);
        assert_eq!(s.status.response_code, 404);
        assert_eq!(s.status.code, (9, 12));
        assert_eq!(s.status.text, (14, 23));

        let s = parse_status_line(b"HTTP/0.9", false);
        assert_eq!(s.version, (0, 9));
        assert_eq!(s.status.kind, StatusKind::MissingStatus);
        assert_eq!(parse_status_line(b"HTTP/0.9 200", true).version, (1, 0));
        assert_eq!(parse_status_line(b"HTTP/3.0 200", true).version, (1, 1));
        assert_eq!(parse_status_line(b"HTTP/2.0 200", true).version, (2, 0));
        assert_eq!(parse_status_line(b"garbage", true).version, (1, 0));
        assert_eq!(parse_status_line(b"HTTP/1.1 OK", true).status.kind, StatusKind::MissingCode);
        let s = parse_status_line(b"HTTP/1.1 99999999999", true);
        assert_eq!(s.status.response_code, i32::MAX);
        assert_eq!(s.status.text.0, s.status.text.1);
    }

    #[test]
    fn indexing_and_splitting() {
        let raw = b"HTTP/1.1 200\0Cache-Control: max-age=1, \"a,b\" ,,x\0 bad: 1\0\0\
                    nocolon\0Set-Cookie: a=b, c=d\0Foo : bar \0b@d: x\0Empty:\0\0";
        let parsed = index(raw, 13);
        assert_eq!(
            pairs(raw, &parsed),
            vec![
                p("Cache-Control", "max-age=1"),
                p("", "\"a,b\""),
                p("", ""),
                p("", "x"),
                p("Set-Cookie", "a=b, c=d"),
                p("Foo", "bar"),
                p("Empty", ""),
            ]
        );
        // Continuations point at the end of the whole value.
        assert_eq!(parsed[1].name_begin, parsed[3].value_end);
        assert_eq!(parsed[2].name_end, parsed[3].value_end);
        assert!(parsed[3].is_continuation());
    }

    #[test]
    fn unterminated_quote_swallows_commas() {
        let raw = b"X\0a: \"x,y\\\",z, w\0\0";
        assert_eq!(pairs(raw, &index(raw, 2)), vec![p("a", "\"x,y\\\",z, w")]);
        let raw = b"X\0a: \"x\\\"\",z\0\0";
        assert_eq!(pairs(raw, &index(raw, 2)), vec![p("a", "\"x\\\"\""), p("", "z")]);
    }

    #[test]
    fn built_headers() {
        let raw = b"HTTP/1.1 200\0A: 1, 2 \0Date:x, y\0:\0\0";
        let colons = [14u32, 26, 32];
        let mut v = Vec::new();
        index_built_headers(raw, 13, &colons, &mut |e| v.push(e));
        assert_eq!(pairs(raw, &v), vec![p("A", "1"), p("", "2"), p("Date", "x, y"), p("", "")]);
    }

    #[test]
    fn lookups() {
        let raw = b"HTTP/1.1 200\0Cache-Control: no-cache=\"Foo, bar\", max-age=x\0\
                    cache-control: MAX-AGE=10, stale-while-revalidate= 5 \0Pragma: No-Cache\0\
                    Connection: foo, Close\0Age: 99999999999\0\0";
        let parsed = index(raw, 13);
        assert_eq!(find_header(raw, &parsed, 0, b"CACHE-control"), Some(0));
        assert_eq!(find_header(raw, &parsed, 1, b"CACHE-control"), Some(2));
        assert_eq!(find_header(raw, &parsed, 0, b"missing"), None);
        let cc = cache_control(raw, &parsed);
        assert_eq!(cc.max_age, Some(10));
        assert_eq!(cc.stale_while_revalidate, Some(5));
        assert!(cc.pragma_no_cache);
        assert!(!cc.has_restriction);
        assert_eq!(cache_control_seconds(raw, &parsed, b"max-age="), Some(10));
        assert_eq!(connection_keep_alive(raw, &parsed), Some(false));
        let age = header_values(raw, &parsed, b"age").next().unwrap();
        assert_eq!(parse_age(age), Some(u32::MAX));
    }

    #[test]
    fn normalized() {
        let raw = b"X\0A:\0B: 1\0a: x, y\0A: z\0\0";
        let parsed = index(raw, 2);
        let mut out = [0u8; 32];
        let n = normalized_header(raw, &parsed, b"a", &mut out).unwrap();
        assert_eq!(&out[..n], b", x, y, z");
        assert_eq!(normalized_header(raw, &parsed, b"b", &mut []), Some(1));
        assert_eq!(normalized_header(raw, &parsed, b"c", &mut out), None);
    }

    #[test]
    fn numbers() {
        assert_eq!(parse_seconds(b"  12 "), Some(12));
        assert_eq!(parse_seconds(b"1 2"), None);
        assert_eq!(parse_seconds(b"   "), None);
        assert_eq!(parse_seconds(b"99999999999999999999999"), Some(MAX_SECONDS));
        assert_eq!(parse_non_negative_int64(b"-0"), Some(0));
        assert_eq!(parse_non_negative_int64(b"-1"), None);
        assert_eq!(parse_non_negative_int64(b"-"), None);
        assert_eq!(parse_non_negative_int64(b"9223372036854775807"), Some(i64::MAX));
        assert_eq!(parse_non_negative_int64(b"9223372036854775808"), None);
        assert_eq!(parse_non_negative_int64(b" 1"), None);
        assert_eq!(parse_age(b"-1"), None);
        assert_eq!(parse_age(b"4294967295"), Some(u32::MAX));
        assert_eq!(parse_age(b"12 "), None);
    }

    #[test]
    fn rewriting() {
        let mut raw = b"HTTP/1.1 200\0A: 1, 2  \0junk\0B: x\0a: 3\0\0".to_vec();
        let parsed = index(&raw, 13);
        let mut out = vec![0; 64];
        let n = serialize(&raw, &parsed, 0, &mut out);
        assert_eq!(&out[..n], b"HTTP/1.1 200\0A: 1, 2\0B: x\0a: 3\0\0");
        assert_eq!(serialize(&raw, &parsed, 0, &mut []), n);

        let n = remove_header_line(&raw, &parsed, b"a", b"3", &mut out);
        assert_eq!(&out[..n], b"HTTP/1.1 200\0A: 1, 2\0B: x\0\0");

        let mut set = NameSet::new();
        set.insert(b"A");
        set.finish();
        let n = remove_headers_in_place(&mut raw, &parsed, &set);
        assert_eq!(&raw[..n], b"HTTP/1.1 200\0B: x\0\0");
    }

    #[test]
    fn update_merge() {
        let old = b"HTTP/1.1 200\0ETag: 1\0Cache-Control: a\0X-Old: y\0\0";
        let new = b"HTTP/1.1 304\0etag: 2\0cache-control: b\0X-Webkit-Q: z\0\0";
        let (op, np) = (index(old, 13), index(new, 13));
        let n = merge_update(old, &op, new, &np, &mut []);
        let mut out = vec![0; n];
        assert_eq!(merge_update(old, &op, new, &np, &mut out), n);
        assert_eq!(&out[..], &b"HTTP/1.1 200\0cache-control: b\0ETag: 1\0X-Old: y\0\0"[..]);
    }

    #[test]
    fn serialize_filters() {
        let raw = b"HTTP/1.1 200\0Set-Cookie: a\0Cache-Control: no-cache=\"x-foo, BAR\"\0\
                    X-Foo: 1\0bar: 2\0Connection: close\0Content-Range: bytes 1-2/3\0\0";
        let parsed = index(raw, 13);
        let mut out = vec![0; raw.len()];
        let all = PERSIST_SANS_COOKIES
            | PERSIST_SANS_NON_CACHEABLE
            | PERSIST_SANS_HOP_BY_HOP
            | PERSIST_SANS_RANGES;
        let n = serialize(raw, &parsed, all, &mut out);
        assert_eq!(
            &out[..n],
            &b"HTTP/1.1 200\0Cache-Control: no-cache=\"x-foo, BAR\"\0Content-Range: bytes 1-2/3\0\0"[..]
        );
    }

    #[test]
    fn name_set_large() {
        let names: Vec<String> = (0..100).map(|i| format!("X-Header-{i}")).collect();
        let mut set = NameSet::new();
        names.iter().for_each(|n| set.insert(n.as_bytes()));
        set.finish();
        assert!(set.contains(b"x-header-42"));
        assert!(!set.contains(b"x-header-100"));
    }

    #[test]
    fn token_chars_match_definition() {
        for c in 0..=255u8 {
            let expected = !(c >= 0x7f || c <= 0x20 || b"()<>@,;:\\\"/[]?={}".contains(&c));
            assert_eq!(is_token_char(c), expected, "{c}");
        }
    }

    #[test]
    fn eq_ci_matches_std() {
        let mut seed = 1u64;
        for len in 0..40 {
            for _ in 0..2000 {
                let mut a = Vec::new();
                for _ in 0..len {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    a.push((seed >> 56) as u8);
                }
                let mut b = a.clone();
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                if len > 0 {
                    let i = (seed >> 33) as usize % len;
                    b[i] = match seed % 4 {
                        0 => b[i] ^ 0x20,
                        1 => b[i].to_ascii_uppercase(),
                        2 => b[i].wrapping_add(1),
                        _ => b[i] ^ 0xa0,
                    };
                }
                assert_eq!(eq_ci(&a, &b), a.eq_ignore_ascii_case(&b), "{a:?} {b:?}");
            }
        }
        for c in 0..=255u8 {
            for d in 0..=255u8 {
                let (a, b) = ([c; 9], [d; 9]);
                assert_eq!(eq_ci(&a, &b), a.eq_ignore_ascii_case(&b), "{c} {d}");
                assert_eq!(lower8(c as u64) as u8, c.to_ascii_lowercase());
            }
        }
    }

    #[test]
    fn word_scans_match_byte_scans() {
        for b in 0..=255u8 {
            for pos in 0..20 {
                let mut s = vec![b'a'; 20];
                s[pos] = b;
                let mut z = vec![0u8; 20];
                z[pos] = b;
                assert_eq!(find_byte(&s, b), s.iter().position(|&c| c == b));
                assert_eq!(find_nonzero(&z), z.iter().position(|&c| c != 0));
                assert_eq!(find_comma_or_quote(&s), s.iter().position(|&c| c == b',' || c == b'"'));
            }
        }
    }
}
