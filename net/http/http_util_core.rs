// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of the string parsing in `net/http/http_util.h`:
//! HTTP tokens, quoted strings, header and value tokenizers, header block
//! framing, range headers, content codings and Accept-Language lists.
//!
//! Nothing here allocates. Results are byte offsets into the input, or bytes
//! written into a caller-provided buffer or `Sink`, so the C++ adapter
//! (`http_util.cc`) decides where strings live. Behavior matches the C++
//! implementation this replaced byte for byte, quirks included; the quirks
//! are called out where they occur.

/// Receives output pieces. Implemented over `std::string` by the bridge and
/// over `Vec<u8>` in tests.
pub trait Sink {
    fn reserve(&mut self, additional: usize);
    fn push(&mut self, bytes: &[u8]);
}

impl Sink for Vec<u8> {
    fn reserve(&mut self, additional: usize) {
        Vec::reserve(self, additional);
    }
    fn push(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

// --- Character classes --------------------------------------------------

/// RFC 7230 Sec 3.2.6 `tchar`, as a 256-entry table.
static TOKEN_CHAR: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0x21;
    while i < 0x7F {
        t[i] = !matches!(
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
        i += 1;
    }
    t
};

#[inline]
pub fn is_lws(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

#[inline]
pub fn is_token_char(c: u8) -> bool {
    TOKEN_CHAR[c as usize]
}

/// True if every byte of `s` passes `pred`. Checks 16 bytes at a time
/// without branching inside a block, so long inputs stay cheap.
#[inline]
fn all_bytes(s: &[u8], pred: impl Fn(u8) -> bool) -> bool {
    let mut chunks = s.chunks_exact(16);
    for chunk in &mut chunks {
        if !chunk.iter().fold(true, |ok, &c| ok & pred(c)) {
            return false;
        }
    }
    chunks.remainder().iter().all(|&c| pred(c))
}

/// See RFC 7230 Sec 3.2.6 for the definition of `token`.
pub fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && all_bytes(s, is_token_char)
}

/// See RFC 5987 Sec 3.2.1 for the definition of `parmname`.
pub fn is_parm_name(s: &[u8]) -> bool {
    !s.is_empty()
        && all_bytes(s, |c| is_token_char(c) && c != b'*' && c != b'\'' && c != b'%')
}

/// Disallows NUL, CR and LF. Checks 8 bytes at a time.
pub fn is_valid_header_value(s: &[u8]) -> bool {
    let mut words = s.chunks_exact(8);
    for word in &mut words {
        let w = u64::from_le_bytes(word.try_into().unwrap());
        if has_zero_byte(w) | has_zero_byte(w ^ (LO * b'\r' as u64)) | has_zero_byte(w ^ (LO * b'\n' as u64)) {
            return false;
        }
    }
    !words.remainder().iter().any(|&c| c == 0 || c == b'\r' || c == b'\n')
}

const LO: u64 = 0x0101_0101_0101_0101;
const HI: u64 = 0x8080_8080_8080_8080;

/// Whether any byte of `w` is zero.
#[inline]
fn has_zero_byte(w: u64) -> bool {
    w.wrapping_sub(LO) & !w & HI != 0
}

const fn ascii_lower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c | 0x20
    } else {
        c
    }
}

/// `base::EqualsCaseInsensitiveASCII` where `lower` is already lowercase.
#[inline]
fn eq_lower(s: &[u8], lower: &[u8]) -> bool {
    s.len() == lower.len() && s.iter().zip(lower).all(|(&a, &b)| ascii_lower(a) == b)
}

#[inline]
fn starts_with_lower(s: &[u8], lower: &[u8]) -> bool {
    s.len() >= lower.len() && eq_lower(&s[..lower.len()], lower)
}

/// Case-insensitive membership test for a short list of lowercase names.
/// Compares lengths first, so most names are rejected with no byte compares.
#[inline]
fn in_list_lower(s: &[u8], list: &[&[u8]]) -> bool {
    list.iter().any(|item| eq_lower(s, item))
}

// --- Methods and header names -------------------------------------------

pub fn is_method_safe(method: &[u8]) -> bool {
    matches!(method, b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE")
}

pub fn is_method_idempotent(method: &[u8]) -> bool {
    is_method_safe(method) || matches!(method, b"PUT" | b"DELETE")
}

/// From the fetch standard.
const FORBIDDEN_HEADER_FIELDS: &[&[u8]] = &[
    b"accept-charset",
    b"accept-encoding",
    b"access-control-request-headers",
    b"access-control-request-method",
    b"connection",
    b"content-length",
    b"cookie",
    b"cookie2",
    b"date",
    b"dnt",
    b"expect",
    b"host",
    b"keep-alive",
    b"origin",
    b"referer",
    b"set-cookie",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
    // TODO(mmenke): This is no longer banned, but still here due to issues
    // mentioned in https://crbug.com/571722.
    b"user-agent",
    b"via",
];

const FORBIDDEN_HEADER_FIELDS_WITH_FORBIDDEN_METHOD: &[&[u8]] =
    &[b"x-http-method", b"x-http-method-override", b"x-method-override"];

const FORBIDDEN_METHODS: &[&[u8]] = &[b"connect", b"trace", b"track"];

pub fn is_safe_header(name: &[u8], value: &[u8]) -> bool {
    if starts_with_lower(name, b"proxy-") || starts_with_lower(name, b"sec-") {
        return false;
    }
    if in_list_lower(name, FORBIDDEN_HEADER_FIELDS) {
        return false;
    }
    if in_list_lower(name, FORBIDDEN_HEADER_FIELDS_WITH_FORBIDDEN_METHOD) {
        let mut it = ValuesState::new();
        while values_next(value, b',', true, &mut it) {
            if in_list_lower(&value[it.value_begin..it.value_end], FORBIDDEN_METHODS) {
                return false;
            }
        }
    }
    true
}

const NON_COALESCING_HEADERS: &[&[u8]] = &[
    b"date",
    b"expires",
    b"last-modified",
    b"location", // See bug 1050541 for details
    b"retry-after",
    b"set-cookie",
    // The format of auth-challenges mixes both space separated tokens and
    // comma separated properties, so coalescing on comma won't work.
    b"www-authenticate",
    b"proxy-authenticate",
    // STS specifies that UAs must not process any STS headers after the first
    // one.
    b"strict-transport-security",
];

pub fn is_non_coalescing_header(name: &[u8]) -> bool {
    in_list_lower(name, NON_COALESCING_HEADERS)
}

// --- Whitespace ---------------------------------------------------------

/// Narrows `[begin, end)` of `s` past leading and trailing LWS.
#[inline]
pub fn trim_lws_range(s: &[u8], mut begin: usize, mut end: usize) -> (usize, usize) {
    while begin < end && is_lws(s[begin]) {
        begin += 1;
    }
    while begin < end && is_lws(s[end - 1]) {
        end -= 1;
    }
    (begin, end)
}

#[inline]
pub fn trim_lws(s: &[u8]) -> &[u8] {
    let (b, e) = trim_lws_range(s, 0, s.len());
    &s[b..e]
}

/// `base::kWhitespaceASCII`.
#[inline]
fn is_ascii_whitespace(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | b' ')
}

fn trim_ascii_whitespace(s: &[u8]) -> &[u8] {
    let mut b = 0;
    let mut e = s.len();
    while b < e && is_ascii_whitespace(s[b]) {
        b += 1;
    }
    while b < e && is_ascii_whitespace(s[e - 1]) {
        e -= 1;
    }
    &s[b..e]
}

// --- Quoted strings -----------------------------------------------------

/// Unquotes an RFC 2616 quoted-string into `out`, which must be at least
/// `s.len()` bytes, and returns the length written. Returns `None`, having
/// possibly written to `out`, if `s` is not quoted or, with `strict`, has an
/// unescaped quote inside or an escaped closing quote.
pub fn unquote(s: &[u8], strict: bool, out: &mut [u8]) -> Option<usize> {
    if s.len() < 2 || s[0] != b'"' || s[s.len() - 1] != b'"' {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    let out = &mut out[..inner.len()];
    // Fast path: copy runs with no backslash in one go.
    let mut n = 0;
    let mut i = 0;
    while i < inner.len() {
        let run = inner[i..].iter().position(|&c| c == b'\\' || (strict && c == b'"'));
        let run_end = run.map_or(inner.len(), |r| i + r);
        out[n..n + (run_end - i)].copy_from_slice(&inner[i..run_end]);
        n += run_end - i;
        i = run_end;
        if i == inner.len() {
            break;
        }
        if inner[i] == b'"' {
            return None; // Strict only: unescaped quote.
        }
        // Backslash: the next byte is taken literally.
        i += 1;
        if i == inner.len() {
            if strict {
                return None; // Terminal quote is escaped.
            }
            break;
        }
        out[n] = inner[i];
        n += 1;
        i += 1;
    }
    Some(n)
}

/// The length of `quote(s)`.
pub fn quoted_len(s: &[u8]) -> usize {
    2 + s.len() + s.iter().filter(|&&c| c == b'"' || c == b'\\').count()
}

/// Writes `s` as a quoted-string into `out`, which must be exactly
/// `quoted_len(s)` bytes.
pub fn quote(s: &[u8], out: &mut [u8]) {
    let mut n = 1;
    out[0] = b'"';
    for &c in s {
        if c == b'"' || c == b'\\' {
            out[n] = b'\\';
            n += 1;
        }
        out[n] = c;
        n += 1;
    }
    out[n] = b'"';
}

// --- Header blocks ------------------------------------------------------

/// Finds "http" (any case) within the first 4 + 4 bytes of `buf`.
pub fn locate_start_of_status_line(buf: &[u8]) -> Option<usize> {
    const SLOP: usize = 4;
    const HTTP_LEN: usize = 4;
    if buf.len() < HTTP_LEN {
        return None;
    }
    let i_max = (buf.len() - HTTP_LEN).min(SLOP);
    (0..=i_max).find(|&i| eq_lower(&buf[i..i + HTTP_LEN], b"http"))
}

/// Index of the first `needle` in `s` at or after `from`, 8 bytes at a time.
#[inline]
fn find_byte(s: &[u8], from: usize, needle: u8) -> Option<usize> {
    let pattern = LO * needle as u64;
    let mut i = from;
    while i + 8 <= s.len() {
        let word = u64::from_le_bytes(s[i..i + 8].try_into().unwrap()) ^ pattern;
        let found = word.wrapping_sub(LO) & !word & HI;
        if found != 0 {
            return Some(i + (found.trailing_zeros() / 8) as usize);
        }
        i += 8;
    }
    s[i.min(s.len())..].iter().position(|&c| c == needle).map(|p| i + p)
}

/// Returns the offset just past the blank line ending a header block that
/// starts at `i`. The block ends at "\n\n" or "\n\r\n". With
/// `accept_empty_header_list`, a line break at `i` itself also ends it.
pub fn locate_end_of_headers(buf: &[u8], i: usize, accept_empty_header_list: bool) -> Option<usize> {
    // Just past the previous '\n', if any. An empty header list acts as if
    // there were a '\n' just before `i`.
    let mut prev_lf_end = accept_empty_header_list.then_some(i);
    let mut from = i;
    while let Some(p) = find_byte(buf, from, b'\n') {
        if let Some(prev) = prev_lf_end {
            // Only nothing or a single '\r' may sit between the two.
            if prev == p || (prev + 1 == p && buf[prev] == b'\r') {
                return Some(p + 1);
            }
        }
        prev_lf_end = Some(p + 1);
        from = p + 1;
    }
    None
}

/// In order for a line to be continuable, it must specify a non-blank
/// header-name not starting with LWS.
fn is_line_segment_continuable(line: &[u8]) -> bool {
    match line.iter().position(|&c| c == b':') {
        None | Some(0) => false,
        Some(_) => !is_lws(line[0]),
    }
}

/// Copies `src` to `out[n..]` minus any NUL bytes; returns the new `n`.
#[inline]
fn copy_without_nul(out: &mut [u8], mut n: usize, src: &[u8]) -> usize {
    if find_byte(src, 0, 0).is_none() {
        out[n..n + src.len()].copy_from_slice(src);
        return n + src.len();
    }
    for &c in src {
        out[n] = c;
        n += (c != 0) as usize;
    }
    n
}

/// Index of the first CR or LF in `s` at or after `from`, or `s.len()`.
/// Checks 8 bytes at a time.
#[inline]
fn find_eol(s: &[u8], from: usize) -> usize {
    let mut i = from;
    while i + 8 <= s.len() {
        let w = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
        let (cr, lf) = (w ^ (LO * b'\r' as u64), w ^ (LO * b'\n' as u64));
        let found = (cr.wrapping_sub(LO) & !cr & HI) | (lf.wrapping_sub(LO) & !lf & HI);
        if found != 0 {
            // Bytes past the first match may be false positives, but the
            // lowest flagged byte is always a real match.
            return i + (found.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    s[i.min(s.len())..].iter().position(|&c| c == b'\r' || c == b'\n').map_or(s.len(), |p| i + p)
}

/// `HttpUtil::AssembleRawHeaders()`, writing into `out`, which must be at
/// least `input.len() + 2` bytes. Returns the length written.
///
/// That bound holds because the status line is copied as is, every later
/// line is preceded in the input by at least one CR or LF that becomes the
/// single '\0' before it in the output, a continuation line also drops at
/// least one LWS byte for the one space it gains, and the end adds "\0\0".
pub fn assemble_raw_headers(input: &[u8], out: &mut [u8]) -> usize {
    let mut input = input;
    // Skip any leading slop, since the consumers of this output
    // (HttpResponseHeaders) don't deal with it.
    if let Some(start) = locate_start_of_status_line(input) {
        input = &input[start..];
    }
    let status_end = find_eol(input, 0);
    let mut n = copy_without_nul(out, 0, &input[..status_end]);

    // After the status line, every subsequent line is a header line segment.
    // Should a segment start with LWS, it is a continuation of the previous
    // line's field-value. Lines are delimited by runs of [\r\n]+.
    let mut prev_line_continuable = false;
    let mut pos = status_end;
    let is_eol = |c: u8| c == b'\r' || c == b'\n';
    loop {
        while pos < input.len() && is_eol(input[pos]) {
            pos += 1;
        }
        if pos == input.len() {
            break;
        }
        let start = pos;
        pos = find_eol(input, pos);
        let line = &input[start..pos];
        if prev_line_continuable && is_lws(line[0]) {
            // Join continuation; reduce the leading LWS to a single SP.
            out[n] = b' ';
            let rest = line.iter().position(|&c| !is_lws(c)).map_or(&[][..], |p| &line[p..]);
            n = copy_without_nul(out, n + 1, rest);
        } else {
            // Terminate the previous line ('\0' is the canonical line
            // terminator) and copy the line.
            out[n] = 0;
            n = copy_without_nul(out, n + 1, line);
            prev_line_continuable = is_line_segment_continuable(line);
        }
    }
    out[n] = 0;
    out[n + 1] = 0;
    n + 2
}

/// `HttpUtil::ConvertHeadersBackToHTTPResponse()`.
pub fn convert_headers_back_to_http_response(s: &[u8], sink: &mut impl Sink) {
    let tokens = || s.split(|&c| c == 0).filter(|t| !t.is_empty());
    sink.reserve(tokens().map(|t| t.len() + 2).sum::<usize>() + 2);
    for t in tokens() {
        sink.push(t);
        sink.push(b"\r\n");
    }
    sink.push(b"\r\n");
}

// --- Tokenizers ---------------------------------------------------------

/// State of a `ValuesIterator`, which splits on one delimiter byte outside
/// double quotes and trims LWS. Mirrors `base::StringTokenizer` with quote
/// chars `"`, including its behavior when called again after the end.
#[derive(Clone, Copy, Debug)]
pub struct ValuesState {
    /// The tokenizer's `token_end_`.
    pub pos: usize,
    /// The tokenizer's `token_is_delim_`.
    pub is_delim: bool,
    pub value_begin: usize,
    pub value_end: usize,
}

impl ValuesState {
    pub const fn new() -> Self {
        Self { pos: 0, is_delim: true, value_begin: 0, value_end: 0 }
    }
}

impl Default for ValuesState {
    fn default() -> Self {
        Self::new()
    }
}

/// Scans one token from `pos`: up to the next unquoted `delim`. Inside a
/// double-quoted run, a backslash escapes the next byte.
#[inline]
fn scan_token(s: &[u8], mut pos: usize, delim: u8) -> usize {
    while pos < s.len() {
        let c = s[pos];
        if c == delim {
            break;
        }
        pos += 1;
        if c == b'"' {
            // Find the closing quote; an unterminated one runs to the end.
            let mut escape = false;
            while pos < s.len() {
                let q = s[pos];
                pos += 1;
                if escape {
                    escape = false;
                } else if q == b'\\' {
                    escape = true;
                } else if q == b'"' {
                    break;
                }
            }
        }
    }
    pos
}

/// `HttpUtil::ValuesIterator::GetNext()`. Updates `value_begin`/`value_end`
/// for every token looked at, as the C++ did.
pub fn values_next(s: &[u8], delim: u8, ignore_empty: bool, st: &mut ValuesState) -> bool {
    loop {
        // base::StringTokenizer::FullGetNext().
        let token = loop {
            if st.is_delim {
                st.is_delim = false;
                let begin = st.pos;
                st.pos = scan_token(s, begin, delim);
                if begin != st.pos || !ignore_empty {
                    break Some(begin);
                }
            }
            st.is_delim = true;
            if st.pos == s.len() {
                break None;
            }
            st.pos += 1;
        };
        let Some(begin) = token else {
            return false;
        };
        (st.value_begin, st.value_end) = trim_lws_range(s, begin, st.pos);
        if !ignore_empty || st.value_begin != st.value_end {
            return true;
        }
    }
}

/// State of a `HeadersIterator`.
#[derive(Clone, Copy, Debug, Default)]
pub struct HeadersState {
    pub pos: usize,
    pub name_begin: usize,
    pub name_end: usize,
    pub values_begin: usize,
    pub values_end: usize,
}

/// `HttpUtil::HeadersIterator::GetNext()`: splits `s` into lines on any byte
/// of `delims` and returns the next well-formed "name: value" line. The
/// fields of `st` are updated in the same order as the C++ did, so their
/// values after a `false` return match too.
pub fn headers_next(s: &[u8], delims: &[u8], st: &mut HeadersState) -> bool {
    let is_delim = |c: u8| delims.contains(&c);
    loop {
        // base::StringTokenizer::QuickGetNext().
        while st.pos < s.len() && is_delim(s[st.pos]) {
            st.pos += 1;
        }
        if st.pos == s.len() {
            return false;
        }
        let begin = st.pos;
        while st.pos < s.len() && !is_delim(s[st.pos]) {
            st.pos += 1;
        }
        st.name_begin = begin;
        st.values_end = st.pos;

        let Some(colon) = s[begin..st.pos].iter().position(|&c| c == b':') else {
            continue; // Skip malformed header.
        };
        let colon = begin + colon;
        st.name_end = colon;

        // If the name starts with LWS, it is an invalid line. Leading LWS
        // implies a line continuation, and these should have already been
        // joined by AssembleRawHeaders().
        if st.name_begin == st.name_end || is_lws(s[st.name_begin]) {
            continue;
        }
        (st.name_begin, st.name_end) = trim_lws_range(s, st.name_begin, st.name_end);
        if !is_token(&s[st.name_begin..st.name_end]) {
            continue; // Skip malformed header.
        }
        (st.values_begin, st.values_end) = trim_lws_range(s, colon + 1, st.values_end);
        return true;
    }
}

/// Result of `name_value_pairs_next`. Ranges are offsets into the input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NameValuePair {
    /// False if there was a next element but it was malformed.
    pub valid: bool,
    pub name_begin: usize,
    pub name_end: usize,
    /// The raw value, after recovering from a missing closing quote.
    pub value_begin: usize,
    pub value_end: usize,
    /// The value is a quoted-string; the caller unquotes it with `unquote`.
    pub quoted: bool,
}

/// `HttpUtil::NameValuePairsIterator::GetNext()` up to unquoting. Returns
/// `None` at the end; `Some` with `valid == false` for a malformed element.
pub fn name_value_pairs_next(
    s: &[u8],
    delim: u8,
    values_optional: bool,
    strict_quotes: bool,
    st: &mut ValuesState,
) -> Option<NameValuePair> {
    if !values_next(s, delim, true, st) {
        return None;
    }
    let base = st.value_begin;
    let pair = &s[base..st.value_end];
    let invalid = NameValuePair::default();

    let equals = pair.iter().position(|&c| c == b'=');
    if equals == Some(0) {
        return Some(invalid); // Malformed, no name.
    }
    if equals.is_none() && !values_optional {
        return Some(invalid); // No equals sign and values are required.
    }
    let (nb, ne) = trim_lws_range(pair, 0, equals.unwrap_or(pair.len()));
    let mut out = NameValuePair {
        valid: true,
        name_begin: base + nb,
        name_end: base + ne,
        value_begin: base,
        value_end: base,
        quoted: false,
    };
    let Some(equals) = equals else {
        return Some(out);
    };
    // No quote may appear before the equals sign.
    if pair[nb..ne].contains(&b'"') {
        return Some(invalid);
    }
    let (vb, ve) = trim_lws_range(pair, equals + 1, pair.len());
    if vb == ve {
        return Some(invalid); // Value is empty.
    }
    out.value_begin = base + vb;
    out.value_end = base + ve;
    let value = &pair[vb..ve];
    if value[0] == b'"' {
        if strict_quotes {
            if !is_strictly_quoted(value) {
                return Some(invalid);
            }
            out.quoted = true;
        } else if value.len() == 1 || value[value.len() - 1] != b'"' {
            // Gracefully recover from a missing closing quote by dropping the
            // opening one. Quoted-pairs are left as they are.
            out.value_begin += 1;
        } else {
            out.quoted = true;
        }
    }
    Some(out)
}

/// Whether `unquote(value, true, ..)` would succeed.
fn is_strictly_quoted(value: &[u8]) -> bool {
    if value.len() < 2 || value[0] != b'"' || value[value.len() - 1] != b'"' {
        return false;
    }
    let mut escape = false;
    for &c in &value[1..value.len() - 1] {
        if escape {
            escape = false;
        } else if c == b'\\' {
            escape = true;
        } else if c == b'"' {
            return false;
        }
    }
    !escape
}

// --- Numbers ------------------------------------------------------------

/// `base::StringToInt64()`: optional sign, decimal digits, nothing else.
/// Leading whitespace makes it fail.
pub fn string_to_i64(s: &[u8]) -> Option<i64> {
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: i64 = 0;
    for &c in digits {
        let d = c.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        v = v.checked_mul(10)?;
        v = if neg { v.checked_sub(d as i64)? } else { v.checked_add(d as i64)? };
    }
    Some(v)
}

// --- Ranges -------------------------------------------------------------

/// `HttpByteRange::kPositionNotSpecified`.
pub const POSITION_NOT_SPECIFIED: i64 = -1;

/// The fields of one `HttpByteRange`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub first: i64,
    pub last: i64,
    pub suffix: i64,
}

impl ByteRange {
    const UNSET: Self = Self {
        first: POSITION_NOT_SPECIFIED,
        last: POSITION_NOT_SPECIFIED,
        suffix: POSITION_NOT_SPECIFIED,
    };

    /// `HttpByteRange::IsValid()`.
    fn is_valid(&self) -> bool {
        self.suffix > 0
            || (self.first >= 0 && (self.last == POSITION_NOT_SPECIFIED || self.last >= self.first))
    }
}

/// `HttpUtil::ParseRangeHeader()`. Passes each range the C++ would have
/// appended to `emit`, in order, and returns whether parsing reached the end
/// without an error (the C++ then also requires the output vector to be
/// non-empty).
pub fn parse_range_header(s: &[u8], mut emit: impl FnMut(ByteRange)) -> bool {
    let Some(eq) = s.iter().position(|&c| c == b'=') else {
        return false;
    };
    if !eq_lower(trim_lws(&s[..eq]), b"bytes") {
        return false;
    }
    let set = &s[eq + 1..];
    let mut it = ValuesState::new();
    while values_next(set, b',', true, &mut it) {
        let value = &set[it.value_begin..it.value_end];
        let Some(minus) = value.iter().position(|&c| c == b'-') else {
            return false;
        };
        let mut range = ByteRange::UNSET;
        let first = trim_lws(&value[..minus]);
        if !first.is_empty() {
            match string_to_i64(first) {
                Some(v) => range.first = v,
                None => return false,
            }
        }
        let last = trim_lws(&value[minus + 1..]);
        if !last.is_empty() {
            let Some(v) = string_to_i64(last) else {
                return false;
            };
            if range.first != POSITION_NOT_SPECIFIED {
                range.last = v;
            } else {
                range.suffix = v;
            }
        } else if range.first == POSITION_NOT_SPECIFIED {
            return false;
        }
        if !range.is_valid() {
            return false;
        }
        emit(range);
    }
    true
}

/// Result of `parse_fetch_single_range`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchRange {
    Invalid,
    Suffix(i64),
    RightUnbounded(i64),
    Bounded(i64, i64),
}

/// `HttpUtil::ParseFetchSingleRange()`.
pub fn parse_fetch_single_range(s: &[u8], allow_whitespace: bool) -> FetchRange {
    let Some(mut rest) = s.strip_prefix(b"bytes") else {
        return FetchRange::Invalid;
    };
    let skip_ws = |r: &mut &[u8]| {
        if allow_whitespace {
            while let [b' ' | b'\t', tail @ ..] = *r {
                *r = tail;
            }
        }
    };
    let consume = |r: &mut &[u8], delim: u8| -> bool {
        skip_ws(r);
        match r.split_first() {
            Some((&c, tail)) if c == delim => {
                *r = tail;
                skip_ws(r);
                true
            }
            _ => false,
        }
    };
    // Values too large for i64 saturate to i64::MAX.
    let number = |r: &mut &[u8]| -> Option<i64> {
        let n = r.iter().position(|c| !c.is_ascii_digit()).unwrap_or(r.len());
        if n == 0 {
            return None;
        }
        let v = r[..n].iter().try_fold(0i64, |v, &c| v.checked_mul(10)?.checked_add((c - b'0') as i64));
        *r = &r[n..];
        Some(v.unwrap_or(i64::MAX))
    };
    if !consume(&mut rest, b'=') {
        return FetchRange::Invalid;
    }
    let start = number(&mut rest);
    if !consume(&mut rest, b'-') {
        return FetchRange::Invalid;
    }
    let end = number(&mut rest);
    if !rest.is_empty() {
        return FetchRange::Invalid;
    }
    match (start, end) {
        (None, None) => FetchRange::Invalid,
        (None, Some(e)) => FetchRange::Suffix(e),
        (Some(s), None) => FetchRange::RightUnbounded(s),
        (Some(s), Some(e)) => FetchRange::Bounded(s, e),
    }
}

/// `HttpUtil::ParseContentRangeHeaderFor206()`: returns (first, last,
/// instance length).
pub fn parse_content_range_for_206(s: &[u8]) -> Option<(i64, i64, i64)> {
    let s = trim_lws(s);
    let space = s.iter().position(|&c| c == b' ')?;
    if !eq_lower(trim_lws(&s[..space]), b"bytes") {
        return None;
    }
    let minus = space + 1 + s[space + 1..].iter().position(|&c| c == b'-')?;
    let slash = minus + 1 + s[minus + 1..].iter().position(|&c| c == b'/')?;
    let first = string_to_i64(trim_lws(&s[space + 1..minus])).filter(|&v| v >= 0)?;
    let last = string_to_i64(trim_lws(&s[minus + 1..slash])).filter(|&v| v >= first)?;
    let len = string_to_i64(trim_lws(&s[slash + 1..])).filter(|&v| v > last)?;
    Some((first, last, len))
}

// --- Content codings ----------------------------------------------------

/// Outcome of parsing an Accept-Encoding or Content-Encoding value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodingsStatus {
    /// Rejected before the output set was cleared.
    RejectedUntouched,
    /// The output set was cleared, the encodings emitted so far were added,
    /// then parsing failed.
    Failed,
    Ok,
}

/// Iterates over the non-empty pieces between commas, with LWS trimmed, as
/// (begin, end) offsets.
fn comma_pieces(s: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut pos = 0;
    std::iter::from_fn(move || {
        while pos < s.len() && s[pos] == b',' {
            pos += 1;
        }
        if pos == s.len() {
            return None;
        }
        let begin = pos;
        pos = find_byte(s, pos, b',').unwrap_or(s.len());
        Some(trim_lws_range(s, begin, pos))
    })
}

fn has_lws(s: &[u8]) -> bool {
    s.iter().any(|&c| is_lws(c))
}

/// `HttpUtil::ParseAcceptEncoding()` up to building the set: passes the
/// (begin, end) of each encoding to add, to be lowercased by the caller, to
/// `emit`.
pub fn parse_accept_encoding(s: &[u8], mut emit: impl FnMut(usize, usize)) -> EncodingsStatus {
    if s.contains(&b'"') {
        return EncodingsStatus::RejectedUntouched;
    }
    for (b, e) in comma_pieces(s) {
        let entry = &s[b..e];
        let Some(semi) = entry.iter().position(|&c| c == b';') else {
            if has_lws(entry) {
                return EncodingsStatus::Failed;
            }
            emit(b, e);
            continue;
        };
        let (eb, ee) = trim_lws_range(s, b, b + semi);
        if has_lws(&s[eb..ee]) {
            return EncodingsStatus::Failed;
        }
        let params = trim_lws(&entry[semi + 1..]);
        let Some(eq) = params.iter().position(|&c| c == b'=') else {
            return EncodingsStatus::Failed;
        };
        if !eq_lower(trim_lws(&params[..eq]), b"q") {
            return EncodingsStatus::Failed;
        }
        let q = trim_lws(&params[eq + 1..]);
        match q {
            [] => return EncodingsStatus::Failed,
            [b'1', ..] => {
                if b"1.000".starts_with(q) {
                    emit(eb, ee);
                    continue;
                }
                return EncodingsStatus::Failed;
            }
            [b'0'] => continue,
            [b'0', b'.', digits @ ..] if (1..=3).contains(&digits.len()) => {
                if !digits.iter().all(u8::is_ascii_digit) {
                    return EncodingsStatus::Failed;
                }
                if digits.iter().any(|&c| c != b'0') {
                    emit(eb, ee);
                }
            }
            _ => return EncodingsStatus::Failed,
        }
    }
    EncodingsStatus::Ok
}

/// `HttpUtil::ParseContentEncoding()`, in the same form as
/// `parse_accept_encoding`.
pub fn parse_content_encoding(s: &[u8], mut emit: impl FnMut(usize, usize)) -> EncodingsStatus {
    if s.iter().any(|&c| matches!(c, b'"' | b'=' | b';' | b'*')) {
        return EncodingsStatus::RejectedUntouched;
    }
    for (b, e) in comma_pieces(s) {
        if has_lws(&s[b..e]) {
            return EncodingsStatus::Failed;
        }
        emit(b, e);
    }
    EncodingsStatus::Ok
}

// --- Accept-Language ----------------------------------------------------

/// The primary language subtag: up to the first '-', ASCII whitespace
/// trimmed.
fn base_language_code(language: &[u8]) -> &[u8] {
    let end = language.iter().position(|&c| c == b'-').unwrap_or(language.len());
    trim_ascii_whitespace(&language[..end])
}

/// Builds a comma-separated list without duplicates. Lists are short, so
/// duplicates are found by scanning what was written instead of hashing.
struct LanguageListBuilder<'a, S: Sink> {
    sink: &'a mut S,
    /// The items added so far, each followed by ','.
    seen: Vec<u8>,
    seen_empty: bool,
    /// Mirrors the C++ `str_.empty()`: an empty first item leaves the output
    /// empty, so the next item is written without a leading comma.
    out_empty: bool,
}

impl<S: Sink> LanguageListBuilder<'_, S> {
    fn add(&mut self, lang: &[u8]) {
        if lang.is_empty() {
            if std::mem::replace(&mut self.seen_empty, true) {
                return;
            }
        } else if self.seen.split(|&c| c == b',').any(|item| item == lang) {
            return;
        } else {
            self.seen.extend_from_slice(lang);
            self.seen.push(b',');
        }
        if !self.out_empty {
            self.sink.push(b",");
        }
        self.sink.push(lang);
        self.out_empty &= lang.is_empty();
    }
}

/// `HttpUtil::ExpandLanguageList()`.
pub fn expand_language_list(prefs: &[u8], sink: &mut impl Sink) {
    if prefs.is_empty() {
        return;
    }
    let languages = || prefs.split(|&c| c == b',').map(trim_ascii_whitespace);
    // Each language adds itself and at most its base code, plus commas.
    sink.reserve(2 * prefs.len() + 2);
    let mut builder = LanguageListBuilder {
        sink,
        seen: Vec::with_capacity(prefs.len() + 1),
        seen_empty: false,
        out_empty: true,
    };
    let mut next = languages().peekable();
    while let Some(language) = next.next() {
        builder.add(language);
        let base = base_language_code(language);
        // Skip 'x' and 'i' as a primary language subtag per RFC 5646 section
        // 2.1.1.
        if base == b"x" || base == b"i" {
            continue;
        }
        // Add the primary language subtag if the next language is not part of
        // the same family.
        if next.peek().map_or(true, |&n| base_language_code(n) != base) {
            builder.add(base);
        }
    }
}

/// `HttpUtil::GenerateAcceptLanguageHeader()`.
pub fn generate_accept_language_header(list: &[u8], sink: &mut impl Sink) {
    let tokens = || list.split(|&c| c == b',').filter(|t| !t.is_empty());
    let count = tokens().count();
    // ";q=0.N" for every language but the first.
    sink.reserve(list.len() + 6 * count.saturating_sub(1));
    let mut qvalue10 = 10u8;
    for language in tokens() {
        if qvalue10 == 10 {
            // q=1.0 is implicit.
            sink.push(language);
        } else {
            sink.push(b",");
            sink.push(language);
            sink.push(&[b';', b'q', b'=', b'0', b'.', b'0' + qvalue10]);
        }
        // It does not make sense to have 'q=0'.
        if qvalue10 > 1 {
            qvalue10 -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unq(s: &str, strict: bool) -> Option<String> {
        let mut out = vec![0; s.len()];
        unquote(s.as_bytes(), strict, &mut out).map(|n| String::from_utf8_lossy(&out[..n]).into())
    }

    #[test]
    fn tokens() {
        assert!(is_token(b"text-html"));
        assert!(!is_token(b""));
        assert!(!is_token(b"a b"));
        assert!(!is_token(b"a\x80"));
        assert!(is_parm_name(b"charset"));
        assert!(!is_parm_name(b"char*set"));
        for c in 0..=255u8 {
            let expect = c > 0x20 && c < 0x7F && !b"()<>@,;:\\\"/[]?={}".contains(&c);
            assert_eq!(is_token_char(c), expect, "{c}");
        }
        let long = [b'a'; 40];
        for i in 0..40 {
            let mut s = long;
            s[i] = b' ';
            assert!(!is_token(&s));
            s[i] = b'\n';
            assert!(!is_valid_header_value(&s));
        }
        assert!(is_token(&long));
    }

    #[test]
    fn quoting() {
        assert_eq!(unq("\"a\\\"b\"", false).as_deref(), Some("a\"b"));
        assert_eq!(unq("\"a\"b\"", false).as_deref(), Some("a\"b"));
        assert_eq!(unq("\"a\"b\"", true), None);
        // A backslash before the closing quote escapes it.
        assert_eq!(unq("\"ab\\\"", false).as_deref(), Some("ab"));
        assert_eq!(unq("\"ab\\\"", true), None);
        assert_eq!(unq("\"ab\\\\\"", true).as_deref(), Some("ab\\"));
        assert_eq!(unq("\"ab\\", true), None);
        assert_eq!(unq("\"", false), None);
        assert_eq!(unq("abc", false), None);
        assert_eq!(unq("\"\"", true).as_deref(), Some(""));
        let s = b"a\"b\\c";
        let mut out = vec![0; quoted_len(s)];
        quote(s, &mut out);
        assert_eq!(&out, b"\"a\\\"b\\\\c\"");
    }

    #[test]
    fn end_of_headers() {
        assert_eq!(locate_end_of_headers(b"a\r\n\r\nb", 0, false), Some(5));
        assert_eq!(locate_end_of_headers(b"a\n\nb", 0, false), Some(3));
        assert_eq!(locate_end_of_headers(b"a\n\r\r\n", 0, false), None);
        assert_eq!(locate_end_of_headers(b"\r\n", 0, true), Some(2));
        assert_eq!(locate_end_of_headers(b"\r\n", 0, false), None);
        assert_eq!(locate_end_of_headers(b"xx\nab", 2, true), Some(3));
        assert_eq!(locate_end_of_headers(b"ab", 5, true), None);
        assert_eq!(locate_start_of_status_line(b"  HTTP/1.1"), Some(2));
        assert_eq!(locate_start_of_status_line(b"     http"), None);
    }

    #[test]
    fn assemble() {
        let input = b"junkHTTP/1.1 200\r\nA: b\r\n  c\r\n\r\n d\nB:\0x\n";
        let mut out = vec![0xFF; input.len() + 2];
        let n = assemble_raw_headers(input, &mut out);
        assert_eq!(&out[..n], b"HTTP/1.1 200\0A: b c d\0B:x\0\0");
    }

    #[test]
    fn values_iterator() {
        let s = b" a , \"b,c\" ,, d";
        let mut st = ValuesState::new();
        let mut got = vec![];
        while values_next(s, b',', true, &mut st) {
            got.push(&s[st.value_begin..st.value_end]);
        }
        assert_eq!(got, [&b"a"[..], b"\"b,c\"", b"d"]);
        let mut st = ValuesState::new();
        let mut got = vec![];
        while values_next(b"a,,", b',', false, &mut st) {
            got.push((st.value_begin, st.value_end));
        }
        assert_eq!(got, [(0, 1), (2, 2), (3, 3)]);
    }

    #[test]
    fn name_value_pairs() {
        let s = b"a=1; b=\"x\\\"y\"; c=\"open; d";
        let mut st = ValuesState::new();
        let mut got = vec![];
        while let Some(p) = name_value_pairs_next(s, b';', false, false, &mut st) {
            assert!(p.valid);
            got.push((
                &s[p.name_begin..p.name_end],
                &s[p.value_begin..p.value_end],
                p.quoted,
            ));
        }
        assert_eq!(got[0], (&b"a"[..], &b"1"[..], false));
        assert_eq!(got[1], (&b"b"[..], &b"\"x\\\"y\""[..], true));
        // An unterminated quote runs to the end; the opening quote is dropped.
        assert_eq!(got[2], (&b"c"[..], &b"open; d"[..], false));
        assert_eq!(got.len(), 3);
        let mut st = ValuesState::new();
        let p = name_value_pairs_next(b"d", b';', false, false, &mut st).unwrap();
        assert!(!p.valid);
        let mut st = ValuesState::new();
        let p = name_value_pairs_next(b"a=\"x\"y\"", b';', false, true, &mut st).unwrap();
        assert!(!p.valid);
    }

    #[test]
    fn headers_iterator() {
        let s = b"A: 1\r\n bad: 2\r\n: x\r\nB c: 3\r\nC :  4 \r\n";
        let mut st = HeadersState::default();
        let mut got = vec![];
        while headers_next(s, b"\r\n", &mut st) {
            got.push((&s[st.name_begin..st.name_end], &s[st.values_begin..st.values_end]));
        }
        assert_eq!(got, [(&b"A"[..], &b"1"[..]), (b"C", b"4")]);
    }

    #[test]
    fn ranges() {
        let run = |s: &[u8]| {
            let mut v = vec![];
            let ok = parse_range_header(s, |r| v.push(r));
            (v, ok)
        };
        let (out, ok) = run(b"bytes=0-1, 5-, -3");
        assert!(ok);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0], ByteRange { first: 0, last: 1, suffix: -1 });
        assert_eq!(out[1], ByteRange { first: 5, last: -1, suffix: -1 });
        assert_eq!(out[2], ByteRange { first: -1, last: -1, suffix: 3 });
        assert_eq!(run(b"bytes=0-1,5-2"), (vec![out[0]], false));
        assert_eq!(run(b"items=0-1"), (vec![], false));
        assert_eq!(parse_fetch_single_range(b"bytes=1-", false), FetchRange::RightUnbounded(1));
        assert_eq!(parse_fetch_single_range(b"bytes = -9", true), FetchRange::Suffix(9));
        assert_eq!(parse_fetch_single_range(b"bytes = -9", false), FetchRange::Invalid);
        assert_eq!(
            parse_fetch_single_range(b"bytes=99999999999999999999-1", false),
            FetchRange::Bounded(i64::MAX, 1)
        );
        assert_eq!(parse_content_range_for_206(b"bytes 0-9/10"), Some((0, 9, 10)));
        assert_eq!(parse_content_range_for_206(b"bytes 0-9/9"), None);
        assert_eq!(string_to_i64(b"-9223372036854775808"), Some(i64::MIN));
        assert_eq!(string_to_i64(b"9223372036854775808"), None);
        assert_eq!(string_to_i64(b"+"), None);
        assert_eq!(string_to_i64(b" 1"), None);
    }

    #[test]
    fn encodings() {
        let run = |s: &[u8], f: fn(&[u8], &mut dyn FnMut(usize, usize)) -> EncodingsStatus| {
            let mut got = vec![];
            let st = f(s, &mut |b, e| got.push(s[b..e].to_vec()));
            (st, got)
        };
        let accept: fn(&[u8], &mut dyn FnMut(usize, usize)) -> EncodingsStatus =
            |s, f| parse_accept_encoding(s, f);
        let content: fn(&[u8], &mut dyn FnMut(usize, usize)) -> EncodingsStatus =
            |s, f| parse_content_encoding(s, f);
        let (st, got) = run(b"gzip, deflate;q=0, br;q=0.5, x;q=1.0", accept);
        assert_eq!(st, EncodingsStatus::Ok);
        assert_eq!(got, [b"gzip".to_vec(), b"br".to_vec(), b"x".to_vec()]);
        assert_eq!(run(b"a, b c", accept), (EncodingsStatus::Failed, vec![b"a".to_vec()]));
        assert_eq!(run(b"\"", accept).0, EncodingsStatus::RejectedUntouched);
        assert_eq!(run(b"gzip, br", content).1.len(), 2);
    }

    #[test]
    fn languages() {
        let run = |s: &str| {
            let mut v = Vec::new();
            expand_language_list(s.as_bytes(), &mut v);
            String::from_utf8(v).unwrap()
        };
        assert_eq!(run("en-US,fr,en"), "en-US,en,fr");
        assert_eq!(run("en-US,en-GB,fr"), "en-US,en-GB,en,fr");
        assert_eq!(run(",en"), "en");
        assert_eq!(run("x-a,i-b"), "x-a,i-b");
        let mut v = Vec::new();
        generate_accept_language_header(b"en,fr,,de", &mut v);
        assert_eq!(v, b"en,fr;q=0.9,de;q=0.8");
    }
}
