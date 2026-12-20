/* Based on nsURLParsers.cc from Mozilla
 * -------------------------------------
 * The contents of this file are subject to the Mozilla Public License Version
 * 1.1 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 * http://www.mozilla.org/MPL/
 *
 * Software distributed under the License is distributed on an "AS IS" basis,
 * WITHOUT WARRANTY OF ANY KIND, either express or implied. See the License
 * for the specific language governing rights and limitations under the
 * License.
 *
 * The Original Code is mozilla.org code.
 *
 * The Initial Developer of the Original Code is
 * Netscape Communications Corporation.
 * Portions created by the Initial Developer are Copyright (C) 1998
 * the Initial Developer. All Rights Reserved.
 *
 * Contributor(s):
 *   Darin Fisher (original author)
 *
 * Alternatively, the contents of this file may be used under the terms of
 * either the GNU General Public License Version 2 or later (the "GPL"), or
 * the GNU Lesser General Public License Version 2.1 or later (the "LGPL"),
 * in which case the provisions of the GPL or the LGPL are applicable instead
 * of those above. If you wish to allow use of your version of this file only
 * under the terms of either the GPL or the LGPL, and not to allow others to
 * use your version of this file under the terms of the MPL, indicate your
 * decision by deleting the provisions above and replace them with the notice
 * and other provisions required by the GPL or the LGPL. If you do not delete
 * the provisions above, a recipient may use your version of this file under
 * the terms of any one of the MPL, the GPL or the LGPL.
 *
 * ***** END LICENSE BLOCK ***** */

//! The URL parser: splits a URL spec into its components (scheme, username,
//! password, host, port, path, query and ref) without copying or
//! canonicalizing anything. A Rust port of url_parse.cc and
//! the former url/url_parse_file.cc, generic over 8-bit and 16-bit input.
//!
//! This crate has no FFI; `url_parse_rust.rs` is the cxx bridge that the C++
//! API in url_parse.h forwards to. Every function returns the same components
//! as the C++ it replaces, bit for bit, including the `begin` of components
//! that are not present (the differential test checks this).
//!
//! Nothing here allocates.

#![cfg_attr(not(test), no_std)]

/// A code unit of the input: `u8` (UTF-8 or Latin-1) or `u16` (UTF-16). The
/// parser only looks at ASCII delimiters, so it needs no decoding.
pub trait Unit: Copy {
    fn get(self) -> u32;

    /// The index of the first unit in `s` that is one of `set`.
    #[inline]
    fn find_any<const N: usize>(s: &[Self], set: [u8; N]) -> Option<usize> {
        s.iter().position(|x| set.iter().any(|&c| x.get() == c as u32))
    }

    /// The index of the first `c` in `s`.
    #[inline]
    fn find(s: &[Self], c: u8) -> Option<usize> {
        Self::find_any(s, [c])
    }
}

impl Unit for u8 {
    #[inline(always)]
    fn get(self) -> u32 {
        self as u32
    }

    /// Eight bytes at a time (SWAR), like the `memchr()` that the C++
    /// `find_first_of()` used. Paths and queries are the longest parts of
    /// most URLs.
    #[inline]
    fn find_any<const N: usize>(s: &[u8], set: [u8; N]) -> Option<usize> {
        const LO: u64 = 0x0101_0101_0101_0101;
        const HI: u64 = 0x8080_8080_8080_8080;
        let mut chunks = s.chunks_exact(8);
        let mut offset = 0;
        for chunk in &mut chunks {
            let word = u64::from_le_bytes(chunk.try_into().unwrap());
            let mut found = 0;
            for c in set {
                let x = word ^ (LO * c as u64);
                // The lowest set bit marks the first zero byte, that is, the
                // first `c`; bits above it can be false positives.
                found |= x.wrapping_sub(LO) & !x & HI;
            }
            if found != 0 {
                return Some(offset + (found.trailing_zeros() / 8) as usize);
            }
            offset += 8;
        }
        chunks.remainder().iter().position(|b| set.contains(b)).map(|i| offset + i)
    }
}

impl Unit for u16 {
    #[inline(always)]
    fn get(self) -> u32 {
        self as u32
    }
}

/// `url::Component`: a range of the spec. `len == -1` means the component is
/// absent; `len == 0` means it is present but empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Component {
    pub begin: i32,
    pub len: i32,
}

impl Default for Component {
    fn default() -> Self {
        Self::INVALID
    }
}

impl Component {
    pub const INVALID: Component = Component { begin: 0, len: -1 };

    #[inline]
    pub const fn new(begin: i32, len: i32) -> Self {
        Self { begin, len }
    }

    /// `url::MakeRange()`. Panics, like the C++ `CHECK`, if `begin > end`
    /// or if either does not fit in an `i32`.
    #[inline]
    pub fn range(begin: usize, end: usize) -> Self {
        assert!(begin <= end, "MakeRange: begin > end");
        let begin = i32::try_from(begin).expect("component out of range");
        let len = i32::try_from(end - begin as usize).expect("component out of range");
        Self { begin, len }
    }

    #[inline]
    pub const fn end(&self) -> i32 {
        self.begin + self.len
    }
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.len >= 0
    }
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len <= 0
    }
    #[inline]
    pub const fn is_nonempty(&self) -> bool {
        self.len > 0
    }
    #[inline]
    pub fn reset(&mut self) {
        *self = Self::INVALID;
    }
    #[inline]
    fn offset_by(&mut self, offset: usize) {
        self.begin = i32::try_from(self.begin as usize + offset).expect("component out of range");
    }
    #[inline]
    fn begin_usize(&self) -> usize {
        usize::try_from(self.begin).expect("negative component begin")
    }
    #[inline]
    fn end_usize(&self) -> usize {
        usize::try_from(self.end()).expect("negative component end")
    }
}

/// `url::Parsed`, without `inner_parsed` (see `parse_filesystem_url()`) and
/// without `potentially_dangling_markup`, which only the canonicalizer sets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub scheme: Component,
    pub username: Component,
    pub password: Component,
    pub host: Component,
    pub port: Component,
    pub path: Component,
    pub query: Component,
    pub ref_: Component,
    pub has_opaque_path: bool,
}

/// `url::ParserMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParserMode {
    SpecialUrl,
    NonSpecialUrl,
}

pub const PORT_UNSPECIFIED: i32 = -1;
pub const PORT_INVALID: i32 = -2;

/// The parts of an authority, as `ParseAuthority()` returns them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Authority {
    pub username: Component,
    pub password: Component,
    pub host: Component,
    pub port: Component,
}

/// The parts of a full path, as `ParsePathInternal()` returns them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathParts {
    pub path: Component,
    pub query: Component,
    pub ref_: Component,
}

// ---------------------------------------------------------------------------
// Character classes and helpers from url_parse_internal.h and url_file.h.

#[inline(always)]
pub fn is_slash_or_backslash(c: u32) -> bool {
    c == b'/' as u32 || c == b'\\' as u32
}

/// `ShouldTrimFromUrl()`: spaces and C0 control characters.
#[inline(always)]
pub fn should_trim_from_url(c: u32) -> bool {
    c <= b' ' as u32
}

/// `IsAuthorityTerminator()`.
#[inline(always)]
pub fn is_authority_terminator(c: u32, mode: ParserMode) -> bool {
    match c {
        0x2F | 0x3F | 0x23 => true, // '/', '?', '#'
        0x5C => mode == ParserMode::SpecialUrl,
        _ => false,
    }
}

/// `TrimUrl()`: the start of the untrimmed part and the start of the trailing
/// trimmed part.
pub fn trim_url<T: Unit>(spec: &[T], trim_path_end: bool) -> (usize, usize) {
    let mut begin = 0;
    let mut end = spec.len();
    while begin < end && should_trim_from_url(spec[begin].get()) {
        begin += 1;
    }
    if trim_path_end {
        while begin < end && should_trim_from_url(spec[end - 1].get()) {
            end -= 1;
        }
    }
    (begin, end)
}

/// `CountConsecutiveSlashesOrBackslashes()`.
#[inline]
pub fn count_consecutive_slashes_or_backslashes<T: Unit>(spec: &[T], begin: usize) -> usize {
    spec.get(begin..).map_or(0, |s| s.iter().take_while(|c| is_slash_or_backslash(c.get())).count())
}

/// `CountConsecutiveSlashes()`.
#[inline]
pub fn count_consecutive_slashes<T: Unit>(spec: &[T], begin: usize) -> usize {
    spec.get(begin..).map_or(0, |s| s.iter().take_while(|c| c.get() == b'/' as u32).count())
}

#[inline]
fn is_ascii_alpha(c: u32) -> bool {
    (c | 0x20).wrapping_sub(b'a' as u32) < 26
}

/// `DoesBeginWindowsDriveSpec()`: "c:" or "c|" at `offset`.
pub fn does_begin_windows_drive_spec<T: Unit>(spec: &[T], offset: usize) -> bool {
    match spec.get(offset..offset.saturating_add(2)) {
        Some([letter, sep]) => {
            is_ascii_alpha(letter.get()) && matches!(sep.get(), 0x3A | 0x7C) // ':' or '|'
        }
        _ => false,
    }
}

/// `DoesBeginUncPath()` with `strict_slashes == false`.
fn does_begin_unc_path<T: Unit>(spec: &[T], offset: usize) -> bool {
    match spec.get(offset..offset.saturating_add(2)) {
        Some([a, b]) => is_slash_or_backslash(a.get()) && is_slash_or_backslash(b.get()),
        _ => false,
    }
}

/// ASCII case-insensitive comparison of `component` of `spec` with
/// `lower_ascii`, which must be lowercase. `CompareSchemeComponent()`.
fn component_equals_ascii<T: Unit>(spec: &[T], component: Component, lower_ascii: &[u8]) -> bool {
    if component.is_empty() {
        return lower_ascii.is_empty();
    }
    let s = &spec[component.begin_usize()..component.end_usize()];
    s.len() == lower_ascii.len()
        && s.iter().zip(lower_ascii).all(|(&c, &l)| {
            let c = c.get();
            let c = if (b'A' as u32..=b'Z' as u32).contains(&c) { c + 0x20 } else { c };
            c == l as u32
        })
}

// ---------------------------------------------------------------------------
// Component parsers.

/// `ExtractScheme()`: skips leading spaces and control characters, then
/// returns everything up to the first ':' (exclusive), if there is one.
pub fn extract_scheme<T: Unit>(url: &[T]) -> Option<Component> {
    let begin = url.iter().position(|c| !should_trim_from_url(c.get()))?;
    let colon = T::find(&url[begin..], b':')?;
    Some(Component::range(begin, begin + colon))
}

fn parse_user_info<T: Unit>(spec: &[T], user: Component) -> (Component, Component) {
    let begin = user.begin_usize();
    let end = user.end_usize();
    match spec[begin..end].iter().position(|c| c.get() == b':' as u32) {
        // <username>:<password>
        Some(colon) => {
            (Component::new(user.begin, colon as i32), Component::range(begin + colon + 1, end))
        }
        // No separator: everything is the username.
        None => (user, Component::INVALID),
    }
}

fn parse_server_info<T: Unit>(spec: &[T], serverinfo: Component) -> (Component, Component) {
    if serverinfo.len == 0 {
        return (Component::INVALID, Component::INVALID);
    }
    let begin = serverinfo.begin_usize();
    let end = serverinfo.end_usize();

    // If the host starts with '[', assume the whole host is an IPv6 literal,
    // unless a later ']' says where it ends. The canonicalizer needs both
    // brackets, but finding an incomplete address is still useful.
    let mut ipv6_terminator: isize =
        if spec[begin].get() == b'[' as u32 { end as isize } else { -1 };
    let mut colon: isize = -1;
    // Find the last ']' and the last ':'.
    for (i, c) in spec[begin..end].iter().enumerate() {
        match c.get() {
            0x5D => ipv6_terminator = (begin + i) as isize,
            0x3A => colon = (begin + i) as isize,
            _ => {}
        }
    }

    if colon > ipv6_terminator {
        // <hostname>:<port>
        let colon = colon as usize;
        let mut host = Component::range(begin, colon);
        if host.len == 0 {
            host.reset();
        }
        (host, Component::range(colon + 1, end))
    } else {
        (serverinfo, Component::INVALID)
    }
}

/// `ParseAuthority()`: splits `auth` of `spec` into user info and server
/// info.
pub fn parse_authority<T: Unit>(spec: &[T], auth: Component, mode: ParserMode) -> Authority {
    debug_assert!(auth.is_valid(), "We should always get an authority");
    let mut out = Authority::default();
    if auth.len <= 0 {
        if mode == ParserMode::NonSpecialUrl {
            // Non-special URLs can have an empty host ("git:///"), which the
            // canonicalizer tells apart from no host ("git:/").
            out.host = Component::new(auth.begin, 0);
        }
        return out;
    }

    // Search backwards for '@', which separates the user info from the server
    // info.
    let begin = auth.begin_usize();
    let end = auth.end_usize();
    match spec[begin..end].iter().rposition(|c| c.get() == b'@' as u32) {
        Some(at) => {
            let at = begin + at;
            (out.username, out.password) = parse_user_info(spec, Component::range(begin, at));
            (out.host, out.port) = parse_server_info(spec, Component::range(at + 1, end));
        }
        None => (out.host, out.port) = parse_server_info(spec, auth),
    }
    out
}

/// `ParsePort()`: the port number, `PORT_UNSPECIFIED` if `port` is empty or
/// absent, or `PORT_INVALID`.
pub fn parse_port<T: Unit>(spec: &[T], port: Component) -> i32 {
    if port.is_empty() {
        return PORT_UNSPECIFIED;
    }
    let digits = &spec[port.begin_usize()..port.end_usize()];
    // Skip leading zeros.
    let digits = match digits.iter().position(|c| c.get() != b'0' as u32) {
        Some(first) => &digits[first..],
        None => return 0, // All zeros.
    };
    if digits.len() > 5 {
        return PORT_INVALID;
    }
    let mut value: u32 = 0;
    for c in digits {
        let d = c.get().wrapping_sub(b'0' as u32);
        if d > 9 {
            return PORT_INVALID;
        }
        value = value * 10 + d;
    }
    if value > 65535 {
        PORT_INVALID
    } else {
        value as i32
    }
}

/// `ParsePathInternal()`: splits a full path, everything after the
/// authority, into path, query and ref. An empty path is reported as absent.
pub fn parse_path<T: Unit>(spec: &[T], path: Component) -> PathParts {
    // path = [/]<segment1>/<segment2>/<...>/<segmentN>;<param>?<query>#<ref>
    debug_assert!(path.is_valid());
    let begin = path.begin_usize();
    let end = path.end_usize();

    // The first '#', then the first '?' before it.
    let ref_sep = T::find(&spec[begin..end], b'#').map(|i| begin + i);
    let query_sep = T::find(&spec[begin..ref_sep.unwrap_or(end)], b'?').map(|i| begin + i);

    let mut out = PathParts::default();
    let mut file_end = end;
    if let Some(r) = ref_sep {
        file_end = r;
        out.ref_ = Component::range(r + 1, end);
    }
    let query_end = file_end;
    if let Some(q) = query_sep {
        file_end = q;
        out.query = Component::range(q + 1, query_end);
    }
    if file_end != begin {
        out.path = Component::range(begin, file_end);
    }
    out
}

fn fill_path<T: Unit>(spec: &[T], path: Component, parsed: &mut Parsed) {
    let p = parse_path(spec, path);
    parsed.path = p.path;
    parsed.query = p.query;
    parsed.ref_ = p.ref_;
}

fn fill_authority<T: Unit>(spec: &[T], auth: Component, mode: ParserMode, parsed: &mut Parsed) {
    let a = parse_authority(spec, auth, mode);
    parsed.username = a.username;
    parsed.password = a.password;
    parsed.host = a.host;
    parsed.port = a.port;
}

fn find_next_authority_terminator<T: Unit>(spec: &[T], start: usize, mode: ParserMode) -> usize {
    let Some(rest) = spec.get(start..) else {
        return spec.len();
    };
    let found = match mode {
        ParserMode::SpecialUrl => T::find_any(rest, *b"/?#\\"),
        ParserMode::NonSpecialUrl => T::find_any(rest, *b"/?#"),
    };
    found.map_or(spec.len(), |i| start + i)
}

/// `ParseAfterSpecialScheme()`: fills in everything but the scheme (and
/// `has_opaque_path`) from `after_scheme`, the index after the ':'.
///
/// Any number of slashes or backslashes may separate the scheme and the
/// authority: "http:foo.com/", "http:/foo.com/", "http:\\foo.com/" and
/// "http:////foo.com/" all have host "foo.com" and path "/".
pub fn parse_after_special_scheme<T: Unit>(spec: &[T], after_scheme: usize, parsed: &mut Parsed) {
    let num_slashes = count_consecutive_slashes_or_backslashes(spec, after_scheme);
    let after_slashes = after_scheme.saturating_add(num_slashes);
    // The authority runs from there to the next terminator.
    let end_auth = find_next_authority_terminator(spec, after_slashes, ParserMode::SpecialUrl);
    // `after_slashes` can be past the end when the caller passes an
    // `after_scheme` past the end (crbug.com/484253361).
    let after_slashes = after_slashes.min(end_auth);
    fill_authority(spec, Component::range(after_slashes, end_auth), ParserMode::SpecialUrl, parsed);
    fill_path(spec, Component::range(end_auth, spec.len()), parsed);
}

/// `ParseAfterNonSpecialScheme()`: fills in everything but the scheme from
/// `after_scheme`, the index after the ':'.
pub fn parse_after_non_special_scheme<T: Unit>(
    spec: &[T],
    after_scheme: usize,
    parsed: &mut Parsed,
) {
    let num_slashes = count_consecutive_slashes(spec, after_scheme);
    if num_slashes >= 2 {
        // "//<authority>": https://url.spec.whatwg.org/#authority-state
        parsed.has_opaque_path = false;
        let after_slashes = after_scheme + 2;
        let end_auth =
            find_next_authority_terminator(spec, after_slashes, ParserMode::NonSpecialUrl);
        fill_authority(
            spec,
            Component::range(after_slashes, end_auth),
            ParserMode::NonSpecialUrl,
            parsed,
        );
        fill_path(spec, Component::range(end_auth, spec.len()), parsed);
        return;
    }
    // "git:/path" is https://url.spec.whatwg.org/#path-state; "git:opaque" is
    // https://url.spec.whatwg.org/#cannot-be-a-base-url-path-state.
    parsed.has_opaque_path = num_slashes == 0;
    parsed.username.reset();
    parsed.password.reset();
    // No host, as opposed to an empty host.
    parsed.host.reset();
    parsed.port.reset();
    fill_path(spec, Component::range(after_scheme, spec.len()), parsed);
}

/// `ParseStandardUrl()`: URLs with a special scheme, such as http.
pub fn parse_standard_url<T: Unit>(url: &[T]) -> Parsed {
    let (begin, end) = trim_url(url, true);
    let url = &url[..end];
    let mut parsed = Parsed::default();
    let after_scheme = match extract_scheme(url) {
        Some(scheme) => {
            parsed.scheme = scheme;
            scheme.end_usize() + 1
        }
        // No colon: say there is no scheme. Calling everything the scheme
        // would be just as invalid but less useful.
        None => begin,
    };
    parse_after_special_scheme(url, after_scheme, &mut parsed);
    parsed
}

/// `ParseNonSpecialUrl()` / `ParseNonSpecialUrlInternal()`.
pub fn parse_non_special_url<T: Unit>(url: &[T], trim_path_end: bool) -> Parsed {
    let (_, end) = trim_url(url, trim_path_end);
    let url = &url[..end];
    let mut parsed = Parsed::default();
    let after_scheme = match extract_scheme(url) {
        Some(scheme) => {
            parsed.scheme = scheme;
            scheme.end_usize() + 1
        }
        None => 0,
    };
    parse_after_non_special_scheme(url, after_scheme, &mut parsed);
    parsed
}

/// `ParsePathUrl()`: a scheme followed by a path, such as "about:foo" or
/// "javascript:alert('bar');".
pub fn parse_path_url<T: Unit>(url: &[T], trim_path_end: bool) -> Parsed {
    let (begin, end) = trim_url(url, trim_path_end);
    let mut parsed = Parsed::default();
    if begin == end {
        return parsed;
    }
    let path_begin = match extract_scheme(&url[begin..end]) {
        Some(mut scheme) => {
            scheme.offset_by(begin);
            parsed.scheme = scheme;
            scheme.end_usize() + 1
        }
        None => begin,
    };
    if path_begin == end {
        return parsed;
    }
    fill_path(url, Component::range(path_begin, end), &mut parsed);
    parsed
}

/// `ParseMailtoUrl()`: a scheme, a path and a query.
pub fn parse_mailto_url<T: Unit>(url: &[T]) -> Parsed {
    let (begin, end) = trim_url(url, true);
    let mut parsed = Parsed::default();
    if begin == end {
        return parsed;
    }
    let path = match extract_scheme(&url[begin..end]) {
        Some(mut scheme) => {
            scheme.offset_by(begin);
            parsed.scheme = scheme;
            let scheme_end = scheme.end_usize();
            (scheme_end != end - 1).then_some((scheme_end + 1, end))
        }
        None => Some((begin, end)),
    };
    // Split the path at the first '?'. No path is absent, not empty.
    if let Some((path_begin, mut path_end)) = path {
        if let Some(q) = T::find(&url[path_begin..path_end], b'?') {
            let q = path_begin + q;
            parsed.query = Component::range(q + 1, path_end);
            path_end = q;
        }
        if path_begin != path_end {
            parsed.path = Component::range(path_begin, path_end);
        }
    }
    parsed
}

/// `ExtractFileName()`: the last segment of `path`, without any ";params".
pub fn extract_file_name<T: Unit>(spec: &[T], path: Component) -> Component {
    if path.is_empty() {
        return Component::INVALID;
    }
    let begin = path.begin_usize();
    let mut file_end = path.end_usize();
    for i in (begin..file_end).rev() {
        let c = spec[i].get();
        if c == b';' as u32 {
            file_end = i;
        } else if is_slash_or_backslash(c) {
            return Component::range(i + 1, file_end);
        }
    }
    // No slash: the whole path is the file name.
    Component::range(begin, file_end)
}

/// `ExtractQueryKeyValue()`: takes the first "key=value" pair off the front
/// of `query`. Returns `None` and leaves `query` alone once it is empty.
pub fn extract_query_key_value<T: Unit>(
    spec: &[T],
    query: &mut Component,
) -> Option<(Component, Component)> {
    if !query.is_nonempty() {
        return None;
    }
    let end = query.end_usize();
    let mut cur = query.begin_usize();
    let is = |i: usize, ch: u8| spec[i].get() == ch as u32;

    let key_begin = cur;
    while cur < end && !is(cur, b'&') && !is(cur, b'=') {
        cur += 1;
    }
    let key = Component::range(key_begin, cur);
    if cur < end && is(cur, b'=') {
        cur += 1;
    }
    let value_begin = cur;
    while cur < end && !is(cur, b'&') {
        cur += 1;
    }
    let value = Component::range(value_begin, cur);
    if cur < end && is(cur, b'&') {
        cur += 1;
    }
    *query = Component::range(cur, end);
    Some((key, value))
}

// ---------------------------------------------------------------------------
// file: URLs (formerly url/url_parse_file.cc).
//
// Interesting IE file:isms...
//
//  INPUT                      OUTPUT
//  =========================  ==============================
//  file:/foo/bar              file:///foo/bar
//  file:foo/                  file:foo/
//  file:/foo/                 file:///foo/
//  file://foo/                file://foo/   (UNC to server "foo")
//  file:///foo/               file:///foo/  (a file)
//  file:////foo/              file://foo/   (UNC to server "foo")
//  file:C:/ and file:/C:/     file://C:/
//
// The number of slashes after "file:" does not matter if what follows looks
// like an absolute drive path; slashes and backslashes are equivalent.

/// UNC path: `after_slashes` is the index after the slashes that follow the
/// scheme. Fills in host, path, query and ref.
fn parse_unc<T: Unit>(url: &[T], after_slashes: usize, parsed: &mut Parsed) {
    let next_slash = url[after_slashes..]
        .iter()
        .position(|c| is_slash_or_backslash(c.get()))
        .map_or(url.len(), |i| after_slashes + i);
    // Everything up to the slash is the UNC host: "file://foo/bar.txt" has
    // host "foo" and path "/bar.txt".
    parsed.host = if after_slashes < next_slash {
        Component::range(after_slashes, next_slash)
    } else {
        Component::INVALID
    };
    if next_slash < url.len() {
        fill_path(url, Component::range(next_slash, url.len()), parsed);
    } else {
        parsed.path.reset();
    }
}

/// `ParseFileUrl()`, with the Windows rules (drive letters and UNC paths
/// without a scheme) when `windows` is true.
pub fn parse_file_url_for<T: Unit>(url: &[T], windows: bool) -> Parsed {
    let (begin, end) = trim_url(url, true);
    let url = &url[..end];
    let mut parsed = Parsed::default();
    let num_slashes = count_consecutive_slashes_or_backslashes(url, begin);

    // On Windows, "c:/foo", "/c:/foo" and "//server/foo" have no scheme. The
    // relative resolver also gives us input like "/c:/foo".
    let after_scheme = if windows && does_begin_windows_drive_spec(url, begin + num_slashes) {
        begin + num_slashes
    } else if windows && does_begin_unc_path(url, begin) {
        // Keep the slashes.
        begin
    } else {
        // A filename can contain a colon: "/foo.c:5" is a file but "foo.c:5"
        // has scheme "foo.c".
        match (num_slashes == 0).then(|| extract_scheme(&url[begin..])).flatten() {
            Some(mut scheme) => {
                scheme.offset_by(begin);
                parsed.scheme = scheme;
                scheme.end_usize() + 1
            }
            None => begin,
        }
    };

    // Empty, all whitespace, or just the scheme ("file:").
    if after_scheme == url.len() {
        return parsed;
    }

    let num_slashes = count_consecutive_slashes_or_backslashes(url, after_scheme);
    let after_slashes = after_scheme + num_slashes;
    let is_unc = if windows {
        // Anything but a drive spec ("file:///C:/") or exactly three slashes
        // is UNC on Windows. Even IE7 treats file:///foo/bar as "/foo/bar".
        !does_begin_windows_drive_spec(url, after_slashes) && num_slashes != 3
    } else {
        // Exactly two slashes means there is a host.
        num_slashes == 2
    };
    if is_unc {
        parse_unc(url, after_slashes, &mut parsed);
        return parsed;
    }

    // The path, including the last slash if any, follows the scheme: as in
    // "file://c:/foo".
    let path_begin = if num_slashes > 0 { after_scheme + num_slashes - 1 } else { after_scheme };
    parsed.host.reset();
    fill_path(url, Component::range(path_begin, url.len()), &mut parsed);
    parsed
}

/// `ParseFileUrl()` for the platform this is built for.
pub fn parse_file_url<T: Unit>(url: &[T]) -> Parsed {
    parse_file_url_for(url, cfg!(windows))
}

// ---------------------------------------------------------------------------
// filesystem: URLs.

/// `ParseFileSystemUrl()`: returns the outer parsed URL and, when the inner
/// URL was parsed, the inner one (`Parsed::inner_parsed()`).
///
/// `is_standard` is `url::IsStandard()` for the inner scheme, which depends
/// on the scheme registry in url_util.cc. `windows` selects the file: rules
/// for an inner file: URL.
pub fn parse_filesystem_url_for<T: Unit>(
    url: &[T],
    windows: bool,
    is_standard: impl FnOnce(&[T]) -> bool,
) -> (Parsed, Option<Parsed>) {
    let (begin, url_len) = trim_url(url, true);
    let mut parsed = Parsed::default();
    if begin == url_len {
        return (parsed, None);
    }

    // A filesystem: URL needs a scheme.
    let Some(mut scheme) = extract_scheme(&url[begin..url_len]) else {
        return (parsed, None);
    };
    scheme.offset_by(begin);
    parsed.scheme = scheme;
    let scheme_end = scheme.end_usize();
    if scheme_end == url_len - 1 {
        return (parsed, None);
    }

    let inner_start = scheme_end + 1;
    let inner_url = &url[inner_start..url_len];
    // Without an inner scheme the best we can do is "filesystem:".
    let Some(mut inner_scheme) = extract_scheme(inner_url) else {
        return (parsed, None);
    };
    inner_scheme.offset_by(inner_start);
    if inner_scheme.end_usize() == url_len - 1 {
        return (parsed, None);
    }

    let mut inner = if component_equals_ascii(url, inner_scheme, b"file") {
        parse_file_url_for(inner_url, windows)
    } else if component_equals_ascii(url, inner_scheme, b"filesystem") {
        // Filesystem URLs don't nest.
        return (parsed, None);
    } else if is_standard(&url[inner_scheme.begin_usize()..inner_scheme.end_usize()]) {
        parse_standard_url(inner_url)
    } else {
        return (parsed, None);
    };

    // Rebase every inner component, present or not, on `url`.
    for c in [
        &mut inner.scheme,
        &mut inner.username,
        &mut inner.password,
        &mut inner.host,
        &mut inner.port,
        &mut inner.query,
        &mut inner.ref_,
        &mut inner.path,
    ] {
        c.begin += inner_start as i32;
    }

    // The query and ref belong to the outer URL.
    parsed.query = inner.query;
    inner.query.reset();
    parsed.ref_ = inner.ref_;
    inner.ref_.reset();

    if !inner.scheme.is_valid() || !inner.path.is_valid() {
        return (parsed, Some(inner));
    }

    // The inner path is "/<type>/<rest>": the inner URL keeps "/<type>" and
    // the outer URL gets the rest. A path that ends before the second slash
    // still says clearly what was meant.
    let inner_path_begin = inner.path.begin_usize();
    if !is_slash_or_backslash(url[inner_path_begin].get()) {
        return (parsed, Some(inner));
    }
    let inner_path_end = url[inner_path_begin + 1..url_len]
        .iter()
        .position(|c| is_slash_or_backslash(c.get()))
        .map_or(url_len, |i| inner_path_begin + 1 + i) as i32;
    let new_inner_path_len = inner_path_end - inner.path.begin;
    parsed.path = Component::new(inner_path_end, inner.path.len - new_inner_path_len);
    inner.path.len = new_inner_path_len;
    (parsed, Some(inner))
}

/// `ParseFileSystemUrl()` for the platform this is built for.
pub fn parse_filesystem_url<T: Unit>(
    url: &[T],
    is_standard: impl FnOnce(&[T]) -> bool,
) -> (Parsed, Option<Parsed>) {
    parse_filesystem_url_for(url, cfg!(windows), is_standard)
}

#[cfg(test)]
mod tests {
    // Tables copied from url/url_parse_unittest.cc.
    use super::*;
    extern crate std;
    use std::vec::Vec;

    type S = Option<&'static str>;

    const STANDARD: &[(&str, S, S, S, S, i32, S, S, S)] = &[
        (
            "http://user:pass@foo:21/bar;par?b#c",
            Some("http"),
            Some("user"),
            Some("pass"),
            Some("foo"),
            21,
            Some("/bar;par"),
            Some("b"),
            Some("c"),
        ),
        ("http:foo.com", Some("http"), None, None, Some("foo.com"), -1, None, None, None),
        ("\t   :foo.com   \n", Some(""), None, None, Some("foo.com"), -1, None, None, None),
        (" foo.com  ", None, None, None, Some("foo.com"), -1, None, None, None),
        ("a:\t foo.com", Some("a"), None, None, Some("\t foo.com"), -1, None, None, None),
        (
            "http://f:21/ b ? d # e ",
            Some("http"),
            None,
            None,
            Some("f"),
            21,
            Some("/ b "),
            Some(" d "),
            Some(" e"),
        ),
        ("http://f:/c", Some("http"), None, None, Some("f"), -1, Some("/c"), None, None),
        ("http://f:0/c", Some("http"), None, None, Some("f"), 0, Some("/c"), None, None),
        (
            "http://f:00000000000000/c",
            Some("http"),
            None,
            None,
            Some("f"),
            0,
            Some("/c"),
            None,
            None,
        ),
        (
            "http://f:00000000000000000000080/c",
            Some("http"),
            None,
            None,
            Some("f"),
            80,
            Some("/c"),
            None,
            None,
        ),
        ("http://f:b/c", Some("http"), None, None, Some("f"), -2, Some("/c"), None, None),
        ("http://f: /c", Some("http"), None, None, Some("f"), -2, Some("/c"), None, None),
        ("http://f:\n/c", Some("http"), None, None, Some("f"), -2, Some("/c"), None, None),
        ("http://f:fifty-two/c", Some("http"), None, None, Some("f"), -2, Some("/c"), None, None),
        ("http://f:999999/c", Some("http"), None, None, Some("f"), -2, Some("/c"), None, None),
        (
            "http://f: 21 / b ? d # e ",
            Some("http"),
            None,
            None,
            Some("f"),
            -2,
            Some("/ b "),
            Some(" d "),
            Some(" e"),
        ),
        ("", None, None, None, None, -1, None, None, None),
        ("  \t", None, None, None, None, -1, None, None, None),
        (":foo.com/", Some(""), None, None, Some("foo.com"), -1, Some("/"), None, None),
        (":foo.com\\", Some(""), None, None, Some("foo.com"), -1, Some("\\"), None, None),
        (":", Some(""), None, None, None, -1, None, None, None),
        (":a", Some(""), None, None, Some("a"), -1, None, None, None),
        (":/", Some(""), None, None, None, -1, None, None, None),
        (":\\", Some(""), None, None, None, -1, None, None, None),
        (":#", Some(""), None, None, None, -1, None, None, Some("")),
        ("#", None, None, None, None, -1, None, None, Some("")),
        ("#/", None, None, None, None, -1, None, None, Some("/")),
        ("#\\", None, None, None, None, -1, None, None, Some("\\")),
        ("#;?", None, None, None, None, -1, None, None, Some(";?")),
        ("?", None, None, None, None, -1, None, Some(""), None),
        ("/", None, None, None, None, -1, None, None, None),
        (":23", Some(""), None, None, Some("23"), -1, None, None, None),
        ("/:23", Some("/"), None, None, Some("23"), -1, None, None, None),
        ("//", None, None, None, None, -1, None, None, None),
        ("::", Some(""), None, None, None, -1, None, None, None),
        ("::23", Some(""), None, None, None, 23, None, None, None),
        ("foo://", Some("foo"), None, None, None, -1, None, None, None),
        (
            "http://a:b@c:29/d",
            Some("http"),
            Some("a"),
            Some("b"),
            Some("c"),
            29,
            Some("/d"),
            None,
            None,
        ),
        ("http://a@c:29/d", Some("http"), Some("a"), None, Some("c"), 29, Some("/d"), None, None),
        ("http://@c:29/d", Some("http"), Some(""), None, Some("c"), 29, Some("/d"), None, None),
        ("http::@c:29", Some("http"), Some(""), Some(""), Some("c"), 29, None, None, None),
        (
            "http://&a:foo(b]c@d:2/",
            Some("http"),
            Some("&a"),
            Some("foo(b]c"),
            Some("d"),
            2,
            Some("/"),
            None,
            None,
        ),
        ("http://::@c@d:2", Some("http"), Some(""), Some(":@c"), Some("d"), 2, None, None, None),
        (
            "http://foo.com:b@d/",
            Some("http"),
            Some("foo.com"),
            Some("b"),
            Some("d"),
            -1,
            Some("/"),
            None,
            None,
        ),
        (
            "http://foo.com/\\@",
            Some("http"),
            None,
            None,
            Some("foo.com"),
            -1,
            Some("/\\@"),
            None,
            None,
        ),
        (
            "http:\\\\foo.com\\",
            Some("http"),
            None,
            None,
            Some("foo.com"),
            -1,
            Some("\\"),
            None,
            None,
        ),
        (
            "http:\\\\a\\b:c\\d@foo.com\\",
            Some("http"),
            None,
            None,
            Some("a"),
            -1,
            Some("\\b:c\\d@foo.com\\"),
            None,
            None,
        ),
        ("foo:/", Some("foo"), None, None, None, -1, None, None, None),
        ("foo:/bar.com/", Some("foo"), None, None, Some("bar.com"), -1, Some("/"), None, None),
        ("foo://///////", Some("foo"), None, None, None, -1, None, None, None),
        (
            "foo://///////bar.com/",
            Some("foo"),
            None,
            None,
            Some("bar.com"),
            -1,
            Some("/"),
            None,
            None,
        ),
        ("foo:////://///", Some("foo"), None, None, None, -1, Some("/////"), None, None),
        ("c:/foo", Some("c"), None, None, Some("foo"), -1, None, None, None),
        ("//foo/bar", None, None, None, Some("foo"), -1, Some("/bar"), None, None),
        (
            "http://foo/path;a??e#f#g",
            Some("http"),
            None,
            None,
            Some("foo"),
            -1,
            Some("/path;a"),
            Some("?e"),
            Some("f#g"),
        ),
        (
            "http://foo/abcd?efgh?ijkl",
            Some("http"),
            None,
            None,
            Some("foo"),
            -1,
            Some("/abcd"),
            Some("efgh?ijkl"),
            None,
        ),
        (
            "http://foo/abcd#foo?bar",
            Some("http"),
            None,
            None,
            Some("foo"),
            -1,
            Some("/abcd"),
            None,
            Some("foo?bar"),
        ),
        ("[61:24:74]:98", Some("[61"), None, None, Some("24:74]"), 98, None, None, None),
        ("http://[61:27]:98", Some("http"), None, None, Some("[61:27]"), 98, None, None, None),
        (
            "http:[61:27]/:foo",
            Some("http"),
            None,
            None,
            Some("[61:27]"),
            -1,
            Some("/:foo"),
            None,
            None,
        ),
        ("http://[1::2]:3:4", Some("http"), None, None, Some("[1::2]:3"), 4, None, None, None),
        ("http://2001::1", Some("http"), None, None, Some("2001:"), 1, None, None, None),
        ("http://[2001::1", Some("http"), None, None, Some("[2001::1"), -1, None, None, None),
        ("http://2001::1]", Some("http"), None, None, Some("2001::1]"), -1, None, None, None),
        ("http://2001::1]:80", Some("http"), None, None, Some("2001::1]"), 80, None, None, None),
        ("http://[2001::1]", Some("http"), None, None, Some("[2001::1]"), -1, None, None, None),
        ("http://[2001::1]:80", Some("http"), None, None, Some("[2001::1]"), 80, None, None, None),
        ("http://[[::]]", Some("http"), None, None, Some("[[::]]"), -1, None, None, None),
    ];
    const FILE_WIN: &[(&str, S, S, S, S, i32, S, S, S)] = &[
        ("file:server", Some("file"), None, None, Some("server"), -1, None, None, None),
        ("  file: server  \t", Some("file"), None, None, Some(" server"), -1, None, None, None),
        ("FiLe:c|", Some("FiLe"), None, None, None, -1, Some("c|"), None, None),
        (
            "FILE:/\\\\/server/file",
            Some("FILE"),
            None,
            None,
            Some("server"),
            -1,
            Some("/file"),
            None,
            None,
        ),
        ("file://server/", Some("file"), None, None, Some("server"), -1, Some("/"), None, None),
        (
            "file://localhost/c:/",
            Some("file"),
            None,
            None,
            Some("localhost"),
            -1,
            Some("/c:/"),
            None,
            None,
        ),
        (
            "file://127.0.0.1/c|\\",
            Some("file"),
            None,
            None,
            Some("127.0.0.1"),
            -1,
            Some("/c|\\"),
            None,
            None,
        ),
        ("file:/", Some("file"), None, None, None, -1, None, None, None),
        ("file:", Some("file"), None, None, None, -1, None, None, None),
        ("file:c:\\fo\\b", Some("file"), None, None, None, -1, Some("c:\\fo\\b"), None, None),
        ("file:/c:\\foo/bar", Some("file"), None, None, None, -1, Some("/c:\\foo/bar"), None, None),
        ("file://c:/f\\b", Some("file"), None, None, None, -1, Some("/c:/f\\b"), None, None),
        ("file:///C:/foo", Some("file"), None, None, None, -1, Some("/C:/foo"), None, None),
        (
            "file://///\\/\\/c:\\f\\b",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/c:\\f\\b"),
            None,
            None,
        ),
        (
            "file:server/file",
            Some("file"),
            None,
            None,
            Some("server"),
            -1,
            Some("/file"),
            None,
            None,
        ),
        (
            "file:/server/file",
            Some("file"),
            None,
            None,
            Some("server"),
            -1,
            Some("/file"),
            None,
            None,
        ),
        (
            "file://server/file",
            Some("file"),
            None,
            None,
            Some("server"),
            -1,
            Some("/file"),
            None,
            None,
        ),
        (
            "file:///server/file",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/server/file"),
            None,
            None,
        ),
        (
            "file://\\server/file",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("\\server/file"),
            None,
            None,
        ),
        (
            "file:////server/file",
            Some("file"),
            None,
            None,
            Some("server"),
            -1,
            Some("/file"),
            None,
            None,
        ),
        (
            "file:///C:/foo.html?#",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/C:/foo.html"),
            Some(""),
            Some(""),
        ),
        (
            "file:///C:/foo.html?query=yes#ref",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/C:/foo.html"),
            Some("query=yes"),
            Some("ref"),
        ),
    ];
    const FILE_POSIX: &[(&str, S, S, S, S, i32, S, S, S)] = &[
        ("file:", Some("file"), None, None, None, -1, None, None, None),
        ("file:path", Some("file"), None, None, None, -1, Some("path"), None, None),
        ("file:path/", Some("file"), None, None, None, -1, Some("path/"), None, None),
        ("file:path/f.txt", Some("file"), None, None, None, -1, Some("path/f.txt"), None, None),
        ("file:/", Some("file"), None, None, None, -1, Some("/"), None, None),
        ("file:/path", Some("file"), None, None, None, -1, Some("/path"), None, None),
        ("file:/path/", Some("file"), None, None, None, -1, Some("/path/"), None, None),
        ("file:/path/f.txt", Some("file"), None, None, None, -1, Some("/path/f.txt"), None, None),
        ("file://", Some("file"), None, None, None, -1, None, None, None),
        ("file://server", Some("file"), None, None, Some("server"), -1, None, None, None),
        ("file://server/", Some("file"), None, None, Some("server"), -1, Some("/"), None, None),
        (
            "file://server/f.txt",
            Some("file"),
            None,
            None,
            Some("server"),
            -1,
            Some("/f.txt"),
            None,
            None,
        ),
        ("file:///", Some("file"), None, None, None, -1, Some("/"), None, None),
        ("file:///path", Some("file"), None, None, None, -1, Some("/path"), None, None),
        ("file:///path/", Some("file"), None, None, None, -1, Some("/path/"), None, None),
        ("file:///path/f.txt", Some("file"), None, None, None, -1, Some("/path/f.txt"), None, None),
        ("file:////", Some("file"), None, None, None, -1, Some("/"), None, None),
        ("file:////path", Some("file"), None, None, None, -1, Some("/path"), None, None),
        ("file:////path/", Some("file"), None, None, None, -1, Some("/path/"), None, None),
        (
            "file:////path/f.txt",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/path/f.txt"),
            None,
            None,
        ),
        ("path/f.txt", None, None, None, None, -1, Some("path/f.txt"), None, None),
        ("path:80/f.txt", Some("path"), None, None, None, -1, Some("80/f.txt"), None, None),
        ("path/f.txt:80", Some("path/f.txt"), None, None, None, -1, Some("80"), None, None),
        ("/path/f.txt", None, None, None, None, -1, Some("/path/f.txt"), None, None),
        ("/path:80/f.txt", None, None, None, None, -1, Some("/path:80/f.txt"), None, None),
        ("/path/f.txt:80", None, None, None, None, -1, Some("/path/f.txt:80"), None, None),
        ("//server/f.txt", None, None, None, Some("server"), -1, Some("/f.txt"), None, None),
        ("//server:80/f.txt", None, None, None, Some("server:80"), -1, Some("/f.txt"), None, None),
        ("//server/f.txt:80", None, None, None, Some("server"), -1, Some("/f.txt:80"), None, None),
        ("///path/f.txt", None, None, None, None, -1, Some("/path/f.txt"), None, None),
        ("///path:80/f.txt", None, None, None, None, -1, Some("/path:80/f.txt"), None, None),
        ("///path/f.txt:80", None, None, None, None, -1, Some("/path/f.txt:80"), None, None),
        ("////path/f.txt", None, None, None, None, -1, Some("/path/f.txt"), None, None),
        ("////path:80/f.txt", None, None, None, None, -1, Some("/path:80/f.txt"), None, None),
        ("////path/f.txt:80", None, None, None, None, -1, Some("/path/f.txt:80"), None, None),
        (
            "file:///foo.html?#",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/foo.html"),
            Some(""),
            Some(""),
        ),
        (
            "file:///foo.html?q=y#ref",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/foo.html"),
            Some("q=y"),
            Some("ref"),
        ),
    ];
    const NON_SPECIAL: &[(&str, S, S, S, S, i32, S, S, S)] = &[
        (
            "git://user:pass@foo:21/bar;par?b#c",
            Some("git"),
            Some("user"),
            Some("pass"),
            Some("foo"),
            21,
            Some("/bar;par"),
            Some("b"),
            Some("c"),
        ),
        ("git://host", Some("git"), None, None, Some("host"), -1, None, None, None),
        (
            "git://host/a/../b",
            Some("git"),
            None,
            None,
            Some("host"),
            -1,
            Some("/a/../b"),
            None,
            None,
        ),
        ("git://host/a b", Some("git"), None, None, Some("host"), -1, Some("/a b"), None, None),
        ("git://ho\\st/", Some("git"), None, None, Some("ho\\st"), -1, Some("/"), None, None),
        ("git://@host", Some("git"), Some(""), None, Some("host"), -1, None, None, None),
        ("git://@", Some("git"), Some(""), None, None, -1, None, None, None),
        ("git://:80", Some("git"), None, None, None, 80, None, None, None),
        ("git://", Some("git"), None, None, Some(""), -1, None, None, None),
        ("git:///", Some("git"), None, None, Some(""), -1, Some("/"), None, None),
        ("git:////", Some("git"), None, None, Some(""), -1, Some("//"), None, None),
        ("git:/", Some("git"), None, None, None, -1, Some("/"), None, None),
        (
            "git:/trailing-space ",
            Some("git"),
            None,
            None,
            None,
            -1,
            Some("/trailing-space"),
            None,
            None,
        ),
    ];
    const OPAQUE: &[(&str, S, S, S, S, i32, S, S, S)] = &[
        ("git:", Some("git"), None, None, None, -1, None, None, None),
        ("git:opaque", Some("git"), None, None, None, -1, Some("opaque"), None, None),
        (
            "git:opaque?a=b#c",
            Some("git"),
            None,
            None,
            None,
            -1,
            Some("opaque"),
            Some("a=b"),
            Some("c"),
        ),
        ("git: o p a q u e ", Some("git"), None, None, None, -1, Some(" o p a q u e"), None, None),
        ("git:opa\\que", Some("git"), None, None, None, -1, Some("opa\\que"), None, None),
    ];
    const PATH_URL: &[(&str, S, S)] = &[
        ("", None, None),
        (":", Some(""), None),
        (":/", Some(""), Some("/")),
        ("/", None, Some("/")),
        (" This is \\interesting// \t", None, Some("This is \\interesting// \t")),
        ("about:", Some("about"), None),
        ("about:blank", Some("about"), Some("blank")),
        ("  about: blank ", Some("about"), Some(" blank ")),
        (
            "javascript :alert(\"He:/l\\l#o?foo\"); ",
            Some("javascript "),
            Some("alert(\"He:/l\\l#o?foo\"); "),
        ),
    ];
    const MAILTO: &[(&str, S, S, S)] = &[
        ("mailto:foo@gmail.com", Some("mailto"), Some("foo@gmail.com"), None),
        ("  mailto: to  \t", Some("mailto"), Some(" to"), None),
        ("mailto:addr1%2C%20addr2 ", Some("mailto"), Some("addr1%2C%20addr2"), None),
        ("Mailto:addr1, addr2 ", Some("Mailto"), Some("addr1, addr2"), None),
        ("mailto:addr1:addr2 ", Some("mailto"), Some("addr1:addr2"), None),
        ("mailto:?to=addr1,addr2", Some("mailto"), None, Some("to=addr1,addr2")),
        ("mailto:?to=addr1%2C%20addr2", Some("mailto"), None, Some("to=addr1%2C%20addr2")),
        ("mailto:addr1?to=addr2", Some("mailto"), Some("addr1"), Some("to=addr2")),
        ("mailto:?body=#foobar#", Some("mailto"), None, Some("body=#foobar#")),
        ("mailto:#?body=#foobar#", Some("mailto"), Some("#"), Some("body=#foobar#")),
    ];
    const FILESYSTEM: &[(&str, S, S, S, S, i32, S, S, S, S)] = &[
        (
            "filesystem:http://user:pass@foo:21/temporary/bar;par?b#c",
            Some("http"),
            Some("user"),
            Some("pass"),
            Some("foo"),
            21,
            Some("/temporary"),
            Some("/bar;par"),
            Some("b"),
            Some("c"),
        ),
        (
            "filesystem:https://foo/persistent/bar;par/",
            Some("https"),
            None,
            None,
            Some("foo"),
            -1,
            Some("/persistent"),
            Some("/bar;par/"),
            None,
            None,
        ),
        (
            "filesystem:file:///persistent/bar;par/",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/persistent"),
            Some("/bar;par/"),
            None,
            None,
        ),
        (
            "filesystem:file:///persistent/bar;par/?query#ref",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/persistent"),
            Some("/bar;par/"),
            Some("query"),
            Some("ref"),
        ),
        (
            "filesystem:file:///persistent",
            Some("file"),
            None,
            None,
            None,
            -1,
            Some("/persistent"),
            Some(""),
            None,
            None,
        ),
        ("filesystem:", None, None, None, None, -1, None, None, None, None),
    ];
    const EXTRACT_FILE_NAME: &[(&str, S)] = &[
        ("http://www.google.com", None),
        ("http://www.google.com/", Some("")),
        ("http://www.google.com/search", Some("search")),
        ("http://www.google.com/search/", Some("")),
        ("http://www.google.com/foo/bar.html?baz=22", Some("bar.html")),
        ("http://www.google.com/foo/bar.html#ref", Some("bar.html")),
        ("http://www.google.com/search/;param", Some("")),
        ("http://www.google.com/foo/bar.html;param#ref", Some("bar.html")),
        ("http://www.google.com/foo/bar.html;foo;param#ref", Some("bar.html")),
        ("http://www.google.com/foo/bar.html?query#ref", Some("bar.html")),
        ("http://www.google.com/foo;/bar.html", Some("bar.html")),
        ("http://www.google.com/foo;/", Some("")),
        ("http://www.google.com/foo;", Some("foo")),
        ("http://www.google.com/;", Some("")),
        ("http://www.google.com/foo;bar;html", Some("foo")),
    ];

    fn utf16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    /// `ComponentMatches()` in url_parse_unittest.cc.
    #[track_caller]
    fn matches(input: &str, expected: S, c: Component) {
        assert!(c.begin >= 0, "{input:?}: begin must be non-negative: {c:?}");
        match expected {
            None => assert_eq!(c.len, -1, "{input:?}: expected no component, got {c:?}"),
            Some(e) => {
                assert!(c.is_valid(), "{input:?}: expected {e:?}, got {c:?}");
                assert_eq!(&input[c.begin as usize..c.end() as usize], e, "{input:?}");
            }
        }
    }

    #[track_caller]
    fn invalid(c: Component) {
        assert_eq!(c, Component::INVALID);
    }

    #[track_caller]
    fn check_case(case: &(&str, S, S, S, S, i32, S, S, S), p: &Parsed) {
        let (input, scheme, user, pass, host, port, path, query, ref_) = *case;
        matches(input, scheme, p.scheme);
        matches(input, user, p.username);
        matches(input, pass, p.password);
        matches(input, host, p.host);
        assert_eq!(parse_port(input.as_bytes(), p.port), port, "{input:?}");
        matches(input, path, p.path);
        matches(input, query, p.query);
        matches(input, ref_, p.ref_);
    }

    #[test]
    fn standard() {
        for case in STANDARD {
            let p = parse_standard_url(case.0.as_bytes());
            check_case(case, &p);
            assert_eq!(p, parse_standard_url(&utf16(case.0)), "{:?}", case.0);
        }
    }

    #[test]
    fn file_posix() {
        for case in FILE_POSIX {
            let p = parse_file_url_for(case.0.as_bytes(), false);
            check_case(case, &p);
            assert!(!p.has_opaque_path);
            assert_eq!(p, parse_file_url_for(&utf16(case.0), false));
        }
    }

    #[test]
    fn file_windows() {
        for case in FILE_WIN {
            let p = parse_file_url_for(case.0.as_bytes(), true);
            check_case(case, &p);
            assert!(!p.has_opaque_path);
            assert_eq!(p, parse_file_url_for(&utf16(case.0), true));
        }
    }

    #[test]
    fn non_special() {
        for case in NON_SPECIAL {
            let p = parse_non_special_url(case.0.as_bytes(), true);
            check_case(case, &p);
            assert!(!p.has_opaque_path, "{:?}", case.0);
        }
        for case in OPAQUE {
            let p = parse_non_special_url(case.0.as_bytes(), true);
            check_case(case, &p);
            assert!(p.has_opaque_path, "{:?}", case.0);
        }
        // Without trimming the end, trailing spaces stay in the path.
        let p = parse_non_special_url(b"git:/a ", false);
        assert_eq!(p.path, Component::new(4, 3));
    }

    /// `Parsed::GetContent()` for a URL that has only a scheme, path, query
    /// and ref.
    fn path_url_content(p: &Parsed) -> Component {
        let begin = if p.path.is_valid() {
            p.path.begin
        } else if p.query.is_valid() {
            p.query.begin - 1
        } else if p.ref_.is_valid() {
            p.ref_.begin - 1
        } else {
            return Component::INVALID;
        };
        let end = [p.ref_, p.query, p.path].iter().find(|c| c.is_valid()).unwrap().end();
        if end == begin {
            Component::INVALID
        } else {
            Component::new(begin, end - begin)
        }
    }

    #[test]
    fn path_url() {
        for &(input, scheme, content) in PATH_URL {
            let p = parse_path_url(input.as_bytes(), false);
            matches(input, scheme, p.scheme);
            matches(input, content, path_url_content(&p));
            invalid(p.username);
            invalid(p.password);
            invalid(p.host);
            invalid(p.port);
        }
        // Trimming the end.
        let p = parse_path_url(b"about:blank \t", true);
        assert_eq!(p.path, Component::new(6, 5));
    }

    #[test]
    fn mailto() {
        for &(input, scheme, path, query) in MAILTO {
            let p = parse_mailto_url(input.as_bytes());
            matches(input, scheme, p.scheme);
            matches(input, path, p.path);
            matches(input, query, p.query);
            assert!(!p.has_opaque_path);
            invalid(p.username);
            invalid(p.password);
            invalid(p.port);
            invalid(p.ref_);
        }
    }

    #[test]
    fn filesystem() {
        let is_standard = |s: &[u8]| s == b"http" || s == b"https";
        for case in FILESYSTEM {
            let (input, i_scheme, i_user, i_pass, i_host, i_port, i_path, path, query, ref_) =
                *case;
            let (p, inner) = parse_filesystem_url_for(input.as_bytes(), false, is_standard);
            matches(input, Some("filesystem"), p.scheme);
            assert_eq!(i_scheme.is_none(), inner.is_none(), "{input:?}");
            if let Some(inner) = inner {
                matches(input, i_scheme, inner.scheme);
                matches(input, i_user, inner.username);
                matches(input, i_pass, inner.password);
                matches(input, i_host, inner.host);
                assert_eq!(parse_port(input.as_bytes(), inner.port), i_port);
                matches(input, i_path, inner.path);
                invalid(inner.query);
                invalid(inner.ref_);
            }
            matches(input, path, p.path);
            matches(input, query, p.query);
            matches(input, ref_, p.ref_);
            assert!(!p.has_opaque_path);
            invalid(p.username);
            invalid(p.password);
            invalid(p.host);
            invalid(p.port);
        }
        // Non-standard and nested inner schemes are not parsed.
        for input in ["filesystem:foo://bar/", "filesystem:filesystem:http://a/t/"] {
            let (p, inner) = parse_filesystem_url_for(input.as_bytes(), false, is_standard);
            assert!(inner.is_none());
            assert_eq!(p.scheme, Component::new(0, 10));
        }
        // Inner components that are absent are still rebased, as in C++.
        let (_, inner) = parse_filesystem_url_for(b"filesystem:http://h/t/x", false, is_standard);
        assert_eq!(inner.unwrap().username, Component::new(11, -1));
    }

    #[test]
    fn extract_file_name_cases() {
        for &(input, expected) in EXTRACT_FILE_NAME {
            let p = parse_standard_url(input.as_bytes());
            matches(input, expected, extract_file_name(input.as_bytes(), p.path));
        }
    }

    /// `NthParameterIs()` in url_parse_unittest.cc.
    fn nth_parameter(url: &str, n: usize) -> Option<(&str, &str)> {
        let mut query = parse_standard_url(url.as_bytes()).query;
        let mut kv = None;
        for _ in 0..n {
            kv = Some(extract_query_key_value(url.as_bytes(), &mut query)?);
        }
        let (k, v) = kv?;
        let s = |c: Component| &url[c.begin as usize..c.end() as usize];
        Some((s(k), s(v)))
    }

    #[test]
    fn extract_query_key_value_cases() {
        assert_eq!(nth_parameter("http://www.google.com", 1), None);
        let a = "http://www.google.com?arg1=1&arg2=2&bar";
        assert_eq!(nth_parameter(a, 1), Some(("arg1", "1")));
        assert_eq!(nth_parameter(a, 2), Some(("arg2", "2")));
        assert_eq!(nth_parameter(a, 3), Some(("bar", "")));
        assert_eq!(nth_parameter(a, 4), None);
        let b = "http://www.google.com?foo=bar&";
        assert_eq!(nth_parameter(b, 1), Some(("foo", "bar")));
        assert_eq!(nth_parameter(b, 2), None);
        let c = "http://www.google.com?&foo=bar";
        assert_eq!(nth_parameter(c, 1), Some(("", "")));
        assert_eq!(nth_parameter(c, 2), Some(("foo", "bar")));
        assert_eq!(nth_parameter(c, 3), None);
        assert_eq!(nth_parameter("http://www.google.com?=foo", 1), Some(("", "foo")));
        assert_eq!(nth_parameter("http://www.google.com?foo=", 1), Some(("foo", "")));
        let f = "http://www.google.com?&&==&=";
        assert_eq!(nth_parameter(f, 1), Some(("", "")));
        assert_eq!(nth_parameter(f, 2), Some(("", "")));
        assert_eq!(nth_parameter(f, 3), Some(("", "=")));
        assert_eq!(nth_parameter(f, 4), Some(("", "")));
        assert_eq!(nth_parameter(f, 5), None);
    }

    #[test]
    fn user_info_utf16() {
        // UsernameOnlyUserInfoUTF16 and EmptyUsernameUserInfoUTF16.
        let s = utf16("http://foo@host/");
        let p = parse_standard_url(&s);
        assert_eq!((p.username, p.password), (Component::new(7, 3), Component::INVALID));
        let s = utf16("http://:pass@host/");
        let p = parse_standard_url(&s);
        assert_eq!((p.username, p.password), (Component::new(7, 0), Component::new(8, 4)));
    }

    #[test]
    fn parse_authority_stays_in_component() {
        // ParseAuthorityDoesNotInspectBeforeComponent.
        let spec = b"@x";
        let a = parse_authority(spec, Component::new(1, 1), ParserMode::SpecialUrl);
        invalid(a.username);
        assert_eq!(a.host, Component::new(1, 1));
        // An empty authority: no host for special URLs, an empty one otherwise.
        let a = parse_authority(spec, Component::new(1, 0), ParserMode::SpecialUrl);
        invalid(a.host);
        let a = parse_authority(spec, Component::new(1, 0), ParserMode::NonSpecialUrl);
        assert_eq!(a.host, Component::new(1, 0));
    }

    #[test]
    fn ports() {
        let p = |s: &str| parse_port(s.as_bytes(), Component::new(0, s.len() as i32));
        assert_eq!(p(""), PORT_UNSPECIFIED);
        assert_eq!(p("0"), 0);
        assert_eq!(p("0000000000"), 0);
        assert_eq!(p("000065535"), 65535);
        assert_eq!(p("65536"), PORT_INVALID);
        assert_eq!(p("99999"), PORT_INVALID);
        assert_eq!(p("123456"), PORT_INVALID);
        assert_eq!(p("8a"), PORT_INVALID);
        assert_eq!(p("-1"), PORT_INVALID);
        assert_eq!(parse_port(&utf16("\u{0660}"), Component::new(0, 1)), PORT_INVALID);
        assert_eq!(parse_port(b"x", Component::INVALID), PORT_UNSPECIFIED);
    }

    #[test]
    fn after_scheme_past_end() {
        // crbug.com/484253361: `after_scheme` can be past the end.
        let mut p = Parsed::default();
        parse_after_special_scheme(b"ab", 5, &mut p);
        assert_eq!(p.host, Component::INVALID);
        invalid(p.path);
    }

    #[test]
    fn extract_scheme_cases() {
        assert_eq!(extract_scheme(b"  http:x"), Some(Component::new(2, 4)));
        assert_eq!(extract_scheme(b":"), Some(Component::new(0, 0)));
        assert_eq!(extract_scheme(b"  "), None);
        assert_eq!(extract_scheme(b"http"), None);
        assert_eq!(extract_scheme(&utf16("\u{e9}:")), Some(Component::new(0, 1)));
    }

    #[test]
    fn non_ascii_utf16_is_not_a_delimiter() {
        // U+012F and U+023F have '/' and '?' in their low byte.
        let s = utf16("http://a\u{012F}b\u{023F}c/");
        let p = parse_standard_url(&s);
        assert_eq!(p.host, Component::new(7, 5));
        assert_eq!(p.path, Component::new(12, 1));
        // Non-ASCII letters do not match "file" case-insensitively.
        assert!(!component_equals_ascii(&utf16("f\u{130}le"), Component::new(0, 4), b"file"));
        assert!(component_equals_ascii(b"FiLe", Component::new(0, 4), b"file"));
    }
}
