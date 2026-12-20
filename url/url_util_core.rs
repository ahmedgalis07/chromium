// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of relative URL resolution
//! (`url/url_canon_relative.cc`) and of the string-level helpers in
//! `url/url_util.cc`: scheme lookup and comparison, `DomainIs()`,
//! `encodeURIComponent` escaping and percent-decoding.
//!
//! Like `url_canon_core`, this crate has no FFI dependency and is unit tested
//! with plain `cargo test`; `url_canon_rust.rs` exposes it to C++. Output uses
//! the same protocol as `url_canon_core` (see [`Out`]): C++ owns the buffer,
//! and Rust reports a larger length when it did not fit.
//!
//! Every function mirrors a C++ function and must produce byte-for-byte the
//! same output.
//!
//! Parts of resolution that depend on code still in C++ (resolving a URL with
//! a new host, which re-parses and re-canonicalizes every component, and
//! resolving an absolute file path) are not done here:
//! [`resolve_relative_url`] reports them back to the caller.

use url_canon_core::{
    append_string_of_type, canonicalize_ip_address, canonicalize_partial_path_internal,
    canonicalize_path, canonicalize_ref, decode_escaped, utf8_encode, CanonMode, Features,
    HostInfo, Out, Unit, CHAR_QUERY,
};

// ---------------------------------------------------------------------------
// Components.
// ---------------------------------------------------------------------------

/// Mirrors `url::Component`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Component {
    pub begin: i32,
    pub len: i32,
}

impl Default for Component {
    fn default() -> Self {
        Component::INVALID
    }
}

impl Component {
    pub const INVALID: Component = Component { begin: 0, len: -1 };

    #[inline]
    pub const fn new(begin: i32, len: i32) -> Self {
        Component { begin, len }
    }

    /// `MakeRange()`.
    #[inline]
    pub fn range(begin: usize, end: usize) -> Self {
        Component { begin: begin as i32, len: (end - begin) as i32 }
    }

    #[inline]
    pub fn is_valid(self) -> bool {
        self.len >= 0
    }

    #[inline]
    pub fn is_empty(self) -> bool {
        self.len <= 0
    }

    #[inline]
    pub fn is_nonempty(self) -> bool {
        self.len > 0
    }

    #[inline]
    pub fn end(self) -> i32 {
        self.begin + self.len
    }

    /// `AsViewOn()`, clamped to `s` so that a component that does not fit
    /// (which canonical input never has) cannot index out of bounds.
    #[inline]
    pub fn on<T>(self, s: &[T]) -> &[T] {
        let begin = (self.begin.max(0) as usize).min(s.len());
        let end = (self.end().max(0) as usize).clamp(begin, s.len());
        &s[begin..end]
    }

    /// Moves a valid component by `by`; an invalid one stays `Component()`.
    #[inline]
    fn offset(self, by: usize) -> Self {
        if self.is_valid() {
            Component::new(self.begin + by as i32, self.len)
        } else {
            self
        }
    }
}

/// `s[..n]`, clamped.
#[inline]
fn prefix<T>(s: &[T], n: i32) -> &[T] {
    &s[..(n.max(0) as usize).min(s.len())]
}

// ---------------------------------------------------------------------------
// Small parsing helpers (url_parse_internal.h, url_file.h,
// url/third_party/mozilla/url_parse.cc).
// ---------------------------------------------------------------------------

#[inline(always)]
fn is_slash_or_backslash(c: u32) -> bool {
    c == b'/' as u32 || c == b'\\' as u32
}

#[inline(always)]
fn should_trim_from_url(c: u32) -> bool {
    c <= b' ' as u32
}

#[inline(always)]
fn is_ascii_alpha(c: u32) -> bool {
    c < 0x80 && (c as u8).is_ascii_alphabetic()
}

/// `TrimUrl()`: the `[begin, end)` range of `spec` without leading (and, if
/// `trim_path_end`, trailing) control characters and spaces.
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

/// `ExtractScheme()`.
pub fn extract_scheme<T: Unit>(url: &[T]) -> Option<Component> {
    let begin = url.iter().position(|c| !should_trim_from_url(c.get()))?;
    let colon = url[begin..].iter().position(|c| c.get() == b':' as u32)?;
    Some(Component::range(begin, begin + colon))
}

/// `CountConsecutiveSlashesOrBackslashes()`.
#[inline]
pub fn count_slashes<T: Unit>(s: &[T], from: usize) -> usize {
    s.get(from..)
        .map_or(0, |rest| rest.iter().take_while(|c| is_slash_or_backslash(c.get())).count())
}

/// `ParsePath()` over all of `spec`: the file path, query and ref.
fn parse_path<T: Unit>(spec: &[T]) -> (Component, Component, Component) {
    let ref_sep = spec.iter().position(|c| c.get() == b'#' as u32);
    let before_ref = ref_sep.unwrap_or(spec.len());
    let query_sep = spec[..before_ref].iter().position(|c| c.get() == b'?' as u32);
    let ref_ = ref_sep.map_or(Component::INVALID, |r| Component::range(r + 1, spec.len()));
    let (file_end, query) = match query_sep {
        Some(q) => (q, Component::range(q + 1, before_ref)),
        None => (before_ref, Component::INVALID),
    };
    let path = if file_end != 0 { Component::range(0, file_end) } else { Component::INVALID };
    (path, query, ref_)
}

/// `DoesBeginWindowsDriveSpec()`.
fn does_begin_windows_drive_spec<T: Unit>(spec: &[T], offset: usize) -> bool {
    spec.len() >= 2
        && offset <= spec.len() - 2
        && is_ascii_alpha(spec[offset].get())
        && matches!(spec[offset + 1].get(), 0x3A /* : */ | 0x7C /* | */)
}

/// `DoesBeginUncPath()` (Windows only).
fn does_begin_unc_path<T: Unit>(text: &[T], offset: usize, strict_slashes: bool) -> bool {
    if offset >= text.len() || text.len() - offset < 2 {
        return false;
    }
    let (c0, c1) = (text[offset].get(), text[offset + 1].get());
    if strict_slashes {
        c0 == b'\\' as u32 && c1 == b'\\' as u32
    } else {
        is_slash_or_backslash(c0) && is_slash_or_backslash(c1)
    }
}

// ---------------------------------------------------------------------------
// Schemes.
// ---------------------------------------------------------------------------

/// `CanonicalSchemeChar()`: the lower-cased scheme character, or 0.
#[inline]
fn canonical_scheme_char(c: u32) -> u8 {
    if c >= 0x80 {
        return 0;
    }
    let b = c as u8;
    if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
        b.to_ascii_lowercase()
    } else {
        0
    }
}

/// `base::EqualsCaseInsensitiveASCII()` against an 8-bit string.
pub fn eq_ignore_ascii_case<T: Unit>(a: &[T], b: &[u8]) -> bool {
    #[inline(always)]
    fn lower(c: u32) -> u32 {
        if (b'A' as u32..=b'Z' as u32).contains(&c) {
            c + 32
        } else {
            c
        }
    }
    a.len() == b.len() && a.iter().zip(b).all(|(x, &y)| lower(x.get()) == lower(y as u32))
}

/// `CompareSchemeComponent()`: whether the scheme `component` of `spec`
/// equals the lower-case `compare_to`. An empty scheme matches only "".
pub fn compare_scheme_component<T: Unit>(
    spec: &[T],
    component: Component,
    compare_to: &[u8],
) -> bool {
    if component.is_empty() {
        return compare_to.is_empty();
    }
    eq_ignore_ascii_case(component.on(spec), compare_to)
}

/// `IsValidScheme()` for a non-empty scheme.
fn is_valid_scheme<T: Unit>(scheme: &[T]) -> bool {
    is_ascii_alpha(scheme[0].get())
        && scheme[1..].iter().all(|c| canonical_scheme_char(c.get()) != 0)
}

/// `AreSchemesEqual()`: `base` is canonical (lower case ASCII).
fn are_schemes_equal<T: Unit>(base: &[u8], cmp: &[T]) -> bool {
    base.len() == cmp.len()
        && base.iter().zip(cmp).all(|(&b, c)| canonical_scheme_char(c.get()) == b)
}

#[inline(always)]
fn is_removable_whitespace(c: u32) -> bool {
    c == b'\r' as u32 || c == b'\n' as u32 || c == b'\t' as u32
}

/// `FindAndCompareScheme()`: finds the scheme of `s` as if tabs and newlines
/// had been removed first (`RemoveUrlWhitespace()`), and compares it with
/// the lower-case `compare`. The scheme's position is in the coordinates of
/// the string without whitespace. Unlike the C++ it replaces, this does not
/// copy the input.
pub fn find_and_compare_scheme<T: Unit>(s: &[T], compare: &[u8]) -> (Option<Component>, bool) {
    if !s.iter().any(|c| is_removable_whitespace(c.get())) {
        return match extract_scheme(s) {
            Some(scheme) => (Some(scheme), compare_scheme_component(s, scheme, compare)),
            None => (None, false),
        };
    }
    // `RemoveUrlWhitespace()` keeps "data:" URLs as they are after leading
    // whitespace; their scheme is then "data" at the start.
    let start = s.iter().take_while(|c| is_removable_whitespace(c.get())).count();
    let trimmed = &s[start..];
    if trimmed.len() > 5 && eq_ignore_ascii_case(&trimmed[..5], b"data:") {
        let scheme = Component::new(0, 4);
        return (Some(scheme), compare_scheme_component(trimmed, scheme, compare));
    }
    // Walk the units that whitespace removal would keep.
    let kept = || s.iter().map(|c| c.get()).filter(|&c| !is_removable_whitespace(c));
    let Some(begin) = kept().position(|c| !should_trim_from_url(c)) else {
        return (None, false);
    };
    let Some(colon) = kept().skip(begin).position(|c| c == b':' as u32) else {
        return (None, false);
    };
    let scheme = Component::range(begin, begin + colon);
    let matches = if colon == 0 {
        compare.is_empty()
    } else {
        colon == compare.len()
            && kept().skip(begin).zip(compare).all(|(c, &d)| {
                let c = if (b'A' as u32..=b'Z' as u32).contains(&c) { c + 32 } else { c };
                let d = d.to_ascii_lowercase() as u32;
                c == d
            })
    };
    (Some(scheme), matches)
}

// ---------------------------------------------------------------------------
// Relative URLs (url_canon_relative.cc).
// ---------------------------------------------------------------------------

/// What the caller needs to know about the base URL: its `url::Parsed` and
/// facts derived from it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Base {
    pub scheme: Component,
    pub host: Component,
    pub path: Component,
    pub query: Component,
    pub ref_: Component,
    /// `Parsed::Length()`.
    pub length: i32,
    /// `Parsed::CountCharactersBefore(Parsed::PATH, false)`.
    pub before_path: i32,
    /// Whether `Parsed::inner_parsed()` is set.
    pub has_inner: bool,
    pub is_file: bool,
}

/// `IsRelativeUrl()`. Returns `None` when `input` cannot be resolved against
/// the base (the C++ function's `false`), otherwise whether it is relative
/// and, if so, the relative part of `input`.
///
/// `is_standard` is `url::IsStandard()` (false for an empty scheme),
/// consulted for the base scheme only when needed: it searches the scheme
/// registry, which stays in C++.
pub fn is_relative_url<T: Unit>(
    base: &[u8],
    base_scheme: Component,
    input: &[T],
    is_base_hierarchical: bool,
    is_standard: &mut dyn FnMut(&[u8]) -> bool,
    windows: bool,
) -> Option<Option<Component>> {
    let (begin, end) = trim_url(input, true);
    let url = &input[begin..end];
    if url.is_empty() {
        // Empty URLs are relative, but do nothing.
        return is_base_hierarchical.then_some(Some(Component::new(begin as i32, 0)));
    }

    // "C:\foo" and "\\server\share" link to files on Windows.
    if windows && (does_begin_windows_drive_spec(url, 0) || does_begin_unc_path(url, 0, true)) {
        return Some(None);
    }

    let whole = Component::range(begin, end);
    // A bare fragment ("#foo") resolves against any base; anything else
    // without a usable scheme needs a hierarchical base.
    let relative_without_scheme =
        || (url[0].get() == b'#' as u32 || is_base_hierarchical).then_some(Some(whole));
    let scheme = match extract_scheme(url) {
        Some(s) if s.len != 0 => s,
        _ => return relative_without_scheme(),
    };
    let url_scheme = scheme.on(url);
    if !is_valid_scheme(url_scheme) {
        return relative_without_scheme();
    }

    // Only a URL with the base's (standard) scheme can be relative.
    let base_scheme_view = if base_scheme.is_valid() { base_scheme.on(base) } else { &[] };
    if !is_standard(base_scheme_view) || !are_schemes_equal(base_scheme_view, url_scheme) {
        return Some(None);
    }
    // "data:bar" on a "data:foo" base is absolute.
    if !is_base_hierarchical {
        return Some(None);
    }
    // A filesystem URL is only relative without a scheme.
    if compare_scheme_component(url, scheme, b"filesystem") {
        return Some(None);
    }
    let colon = scheme.end() as usize;
    // "http:foo.html" and "http:/foo.html" are relative; "http://..." is not.
    if count_slashes(url, colon + 1) <= 1 {
        return Some(Some(Component::range(begin + colon + 1, end)));
    }
    Some(None)
}

/// What [`resolve_relative_url`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// The output is complete.
    Done,
    /// The output is complete up to the query. The caller canonicalizes
    /// `query` and then `ref` of the relative URL with its charset converter
    /// (they are in the coordinates of the relative part).
    NeedsQueryAndRef { query: Component, ref_: Component },
    /// The relative URL is an absolute file path: the caller canonicalizes it
    /// as a file URL. Nothing was written.
    AbsoluteFile,
    /// The relative URL has a host ("//host/path"): the caller replaces the
    /// base's components with its own. Nothing was written.
    RelativeHost,
}

/// The result of [`resolve_relative_url`]. The components replace those of
/// the base `url::Parsed` that their `set_*` flag names; they are in the
/// coordinates of the whole output buffer (see `out_offset`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Resolved {
    pub action: Action,
    pub success: bool,
    pub set_path: bool,
    pub path: Component,
    pub set_query: bool,
    pub query: Component,
    pub set_ref: bool,
    pub ref_: Component,
}

impl Resolved {
    fn new(action: Action, success: bool) -> Self {
        Resolved {
            action,
            success,
            set_path: false,
            path: Component::INVALID,
            set_query: false,
            query: Component::INVALID,
            set_ref: false,
            ref_: Component::INVALID,
        }
    }
}

/// `CopyToLastSlash()`: copies `spec[begin..end]` up to and including its
/// last slash, if it has one.
fn copy_to_last_slash(spec: &[u8], begin: i32, end: i32, out: &mut Out<'_>) {
    let range = Component::new(begin, end - begin).on(spec);
    if let Some(last) = range.iter().rposition(|&c| c == b'/' || c == b'\\') {
        out.extend(&range[..=last]);
    }
}

/// `CopyOneComponent()`.
fn copy_one_component(source: &[u8], component: Component, out: &mut Out<'_>) -> Component {
    if !component.is_valid() {
        return Component::INVALID;
    }
    let begin = out.len();
    out.extend(component.on(source));
    Component::range(begin, out.len())
}

/// `CopyBaseDriveSpecIfNecessary()` (Windows only): copies the base's "/C:"
/// unless the relative path brings its own drive, and returns where the rest
/// of the base path starts.
fn copy_base_drive_spec_if_necessary<T: Unit>(
    base: &[u8],
    base_path_begin: i32,
    base_path_end: i32,
    relative: &[T],
    out: &mut Out<'_>,
) -> i32 {
    if base_path_begin >= base_path_end || does_begin_windows_drive_spec(relative, 0) {
        return base_path_begin;
    }
    let base = prefix(base, base_path_end);
    let b = base_path_begin as usize;
    if b < base.len()
        && is_slash_or_backslash(base[b] as u32)
        && does_begin_windows_drive_spec(base, b + 1)
    {
        out.push(b'/');
        out.push(base[b + 1]);
        out.push(base[b + 2]);
        return base_path_begin + 3;
    }
    base_path_begin
}

/// Writes `?query` if `query` is valid and returns its output component
/// (`CanonicalizeQuery()` without a charset converter).
fn write_query<T: Unit>(rel: &[T], query: Component, out: &mut Out<'_>) -> Component {
    if !query.is_valid() {
        return Component::INVALID;
    }
    out.push(b'?');
    let begin = out.len();
    append_string_of_type(query.on(rel), CHAR_QUERY, out);
    Component::range(begin, out.len())
}

/// `CanonicalizeRef()`.
fn write_ref<T: Unit>(rel: &[T], ref_: Component, out: &mut Out<'_>) -> Component {
    if !ref_.is_valid() {
        return Component::INVALID;
    }
    out.push(b'#');
    let begin = out.len();
    canonicalize_ref(ref_.on(rel), out);
    Component::range(begin, out.len())
}

/// `DoResolveRelativePath()`: resolves `rel`, which is a path, query or ref
/// only, against the base. Components are in `out` coordinates.
fn resolve_relative_path<T: Unit>(
    base_url: &[u8],
    base: &Base,
    rel: &[T],
    has_converter: bool,
    features: Features,
    windows: bool,
    out: &mut Out<'_>,
) -> Resolved {
    let mode = CanonMode::Special; // TODO(crbug.com/40063064): non-special URLs.
    let mut r = Resolved::new(Action::Done, true);
    let (path, query, ref_) = parse_path(rel);

    // Copy the base up to its path.
    if base.path.is_empty() {
        // A non-special URL may have no path ("git://host?q"): copy up to
        // where it would begin.
        out.extend(prefix(base_url, base.before_path));
    } else if path.is_nonempty() && !base.host.is_valid() && !base.is_file && !base.has_inner {
        // A path-only non-special URL ("git:/path") whose path changes: copy
        // just "git:" so that a "/." before the path is not kept.
        out.extend(prefix(base_url, base.scheme.end()));
        out.push(b':');
    } else {
        out.extend(prefix(base_url, base.path.begin));
    }

    // Finishes with the relative query and ref, or leaves them to the caller
    // when it has a charset converter.
    let finish_query_and_ref = |r: &mut Resolved, out: &mut Out<'_>| {
        if has_converter {
            r.action = Action::NeedsQueryAndRef { query, ref_ };
        } else {
            r.set_query = true;
            r.query = write_query(rel, query, out);
            r.set_ref = true;
            r.ref_ = write_ref(rel, ref_, out);
        }
    };

    if path.is_nonempty() {
        let mut true_path_begin = out.len();
        let mut base_path_begin = base.path.begin;
        if windows && base.is_file {
            // Keep the base's drive letter as if it were part of the host.
            base_path_begin = copy_base_drive_spec_if_necessary(
                base_url,
                base.path.begin,
                base.path.end(),
                rel,
                out,
            );
        }

        let rel_path = path.on(rel);
        let mut out_path;
        if is_slash_or_backslash(rel_path[0].get()) {
            // An absolute path replaces the base's.
            let begin = out.len();
            r.success &= canonicalize_path(rel_path, mode, features, out);
            out_path = Component::range(begin, out.len());
        } else {
            // A relative path goes after the base's directory; path
            // canonicalization resolves "." and "..".
            let path_begin = out.len();
            if base.path.is_empty() {
                // "path" against "git://host" is "git://host/path".
                out.push(b'/');
            }
            copy_to_last_slash(base_url, base_path_begin, base.path.end(), out);
            r.success &=
                canonicalize_partial_path_internal(rel_path, path_begin, mode, features, out);
            out_path = Component::range(path_begin, out.len());
        }

        // Without a host, a path starting "//" would read as one: write
        // "/.//path" ("/.//path" against "git:/" is "git:/.//path").
        if !base.host.is_valid() && out_path.len >= 2 && {
            let b = out_path.begin as usize;
            out.at(b) == b'/' && out.at(b + 1) == b'/'
        } {
            out.insert(out_path.begin as usize, b"/.");
            out_path.begin += 2;
            true_path_begin = out_path.begin as usize;
        }
        finish_query_and_ref(&mut r, out);
        // The path includes any drive spec copied above.
        r.set_path = true;
        r.path = Component::range(true_path_begin, out_path.end() as usize);
        return r;
    }

    // The path is unchanged.
    r.set_path = true;
    r.path = copy_one_component(base_url, base.path, out);
    if query.is_valid() {
        finish_query_and_ref(&mut r, out);
        return r;
    }

    // The query is unchanged too, so there is a ref.
    if base.query.is_valid() {
        out.push(b'?');
    }
    r.set_query = true;
    r.query = copy_one_component(base_url, base.query, out);
    if ref_.is_valid() {
        r.set_ref = true;
        r.ref_ = write_ref(rel, ref_, out);
    }
    r
}

/// `DoResolveRelativeUrl()`: resolves `rel_component` of `relative` (as
/// found by [`is_relative_url`]) against the base, writing at the start of
/// `out`. `out_offset` is where `out` starts in the caller's whole output,
/// which the returned components count from.
#[allow(clippy::too_many_arguments)]
pub fn resolve_relative_url<T: Unit>(
    base_url: &[u8],
    base: &Base,
    relative: &[T],
    rel_component: Component,
    has_converter: bool,
    features: Features,
    windows: bool,
    out_offset: usize,
    out: &mut Out<'_>,
) -> Resolved {
    let mut r = if base.scheme.is_empty() {
        // A base without a scheme can't be resolved against: the output is
        // the base.
        out.extend(prefix(base_url, base.length));
        Resolved::new(Action::Done, false)
    } else if rel_component.is_empty() {
        // An empty relative URL is the base without its ref.
        out.extend(prefix(base_url, base.length - (base.ref_.len + 1)));
        let mut r = Resolved::new(Action::Done, true);
        r.set_ref = true;
        r
    } else {
        let rel = rel_component.on(relative);
        let num_slashes = count_slashes(rel, 0);
        let absolute_file = if windows {
            // Two slashes of any kind on a file base, or two backslashes on
            // any base, are a UNC path; a drive spec ("c:\foo") is absolute
            // on any base when nothing precedes it.
            let after_slashes = rel_component.begin as usize + num_slashes;
            does_begin_unc_path(rel, 0, !base.is_file)
                || ((num_slashes == 0 || base.is_file)
                    && does_begin_windows_drive_spec(
                        prefix(relative, rel_component.end()),
                        after_slashes,
                    ))
        } else {
            // A file URL has a host only with exactly two slashes, which the
            // file URL parser handles.
            base.is_file && num_slashes >= 2
        };
        if absolute_file {
            return Resolved::new(Action::AbsoluteFile, true);
        }
        if num_slashes >= 2 {
            return Resolved::new(Action::RelativeHost, true);
        }
        resolve_relative_path(base_url, base, rel, has_converter, features, windows, out)
    };
    r.path = r.path.offset(out_offset);
    r.query = r.query.offset(out_offset);
    r.ref_ = r.ref_.offset(out_offset);
    r
}

/// The part of `DoResolveRelative()` (url_util.cc) that classifies the base
/// and the relative URL.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RelativeKind {
    /// `None`: the relative URL can't be resolved against the base.
    pub relative: Option<Option<Component>>,
    /// The base has "scheme://".
    pub base_is_authority_based: bool,
    /// The base has a scheme and no opaque path.
    pub is_hierarchical_base: bool,
    pub base_is_file: bool,
}

pub fn classify_relative<T: Unit>(
    base: &[u8],
    base_scheme: Component,
    base_has_opaque_path: bool,
    relative: &[T],
    is_standard: &mut dyn FnMut(&[u8]) -> bool,
    windows: bool,
) -> RelativeKind {
    let (mut authority_based, mut hierarchical) = (false, false);
    if base_scheme.is_nonempty() {
        let num_slashes = count_slashes(base, base_scheme.end() as usize + 1);
        authority_based = num_slashes > 1;
        hierarchical = num_slashes > 0;
    }
    let is_hierarchical_base = base_scheme.is_nonempty() && !base_has_opaque_path;
    RelativeKind {
        relative: is_relative_url(
            base,
            base_scheme,
            relative,
            hierarchical || is_hierarchical_base,
            is_standard,
            windows,
        ),
        base_is_authority_based: authority_based,
        is_hierarchical_base,
        base_is_file: base_scheme.is_nonempty()
            && compare_scheme_component(base, base_scheme, b"file"),
    }
}

// ---------------------------------------------------------------------------
// url_util.cc helpers.
// ---------------------------------------------------------------------------

/// `DomainIs()`.
pub fn domain_is(host: &[u8], domain: &[u8]) -> bool {
    let (Some(&host_last), Some(&domain_last)) = (host.last(), domain.last()) else {
        return false;
    };
    // Ignore a trailing dot on the host unless the domain has one too.
    let host_len = host.len() - usize::from(host_last == b'.' && domain_last != b'.');
    if host_len < domain.len() {
        return false;
    }
    let first = host_len - domain.len();
    if &host[first..host_len] != domain {
        return false;
    }
    // "www.google.com" is in "google.com"; "www.iamnotgoogle.com" is not.
    domain[0] == b'.' || host_len == domain.len() || host[first - 1] == b'.'
}

/// `HostIsIPAddress()`. Nothing is written anywhere.
pub fn host_is_ip_address(host: &[u8]) -> bool {
    let mut info = HostInfo::default();
    canonicalize_ip_address(host, &mut Out::new(&mut [], 0), &mut info);
    info.is_ip_address()
}

/// `IsComponentChar()`: what `encodeURIComponent` leaves unescaped.
#[inline]
pub fn is_component_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'!' | b'(' | b')' | b'*' | b'-' | b'.' | b'_' | b'~')
}

/// `EncodeUriComponent()`.
pub fn encode_uri_component(input: &[u8], out: &mut Out<'_>) {
    let mut i = 0;
    while i < input.len() {
        let run = input[i..].iter().take_while(|&&c| is_component_char(c)).count();
        out.extend(&input[i..i + run]);
        i += run;
        if let Some(&c) = input.get(i) {
            url_canon_core::Sink::push_escaped(out, c);
            i += 1;
        }
    }
}

/// `HasInvalidUrlEscapeSequences()`.
pub fn has_invalid_url_escape_sequences(input: &[u8]) -> bool {
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && decode_escaped(input, &mut i).is_none() {
            return true;
        }
        i += 1;
    }
    false
}

/// Where [`decode_url_escape_sequences`] writes.
pub trait DecodeSink {
    fn len(&self) -> usize;
    fn truncate(&mut self, len: usize);
    /// An ASCII unit.
    fn ascii(&mut self, b: u8);
    /// A Unicode scalar value.
    fn code_point(&mut self, cp: u32);
}

/// Decodes to UTF-8.
impl DecodeSink for Out<'_> {
    fn len(&self) -> usize {
        Out::len(self)
    }
    fn truncate(&mut self, len: usize) {
        self.set_len(len);
    }
    #[inline]
    fn ascii(&mut self, b: u8) {
        self.push(b);
    }
    #[inline]
    fn code_point(&mut self, cp: u32) {
        let mut buf = [0; 4];
        self.extend(utf8_encode(cp, &mut buf));
    }
}

/// A fixed-size 16-bit output buffer that counts past its end, like
/// [`Out`].
pub struct Out16<'a> {
    buf: &'a mut [u16],
    len: usize,
}

impl<'a> Out16<'a> {
    pub fn new(buf: &'a mut [u16]) -> Self {
        Out16 { buf, len: 0 }
    }

    #[inline]
    fn push(&mut self, c: u16) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = c;
        }
        self.len += 1;
    }

    /// The length written; larger than the buffer if it did not fit.
    pub fn finish(&self) -> usize {
        self.len
    }
}

/// Decodes to UTF-16.
impl DecodeSink for Out16<'_> {
    fn len(&self) -> usize {
        self.len
    }
    fn truncate(&mut self, len: usize) {
        self.len = len;
    }
    #[inline]
    fn ascii(&mut self, b: u8) {
        self.push(b as u16);
    }
    #[inline]
    fn code_point(&mut self, cp: u32) {
        if cp > 0xFFFF {
            self.push(((cp >> 10) + 0xD7C0) as u16);
            self.push(((cp & 0x3FF) | 0xDC00) as u16);
        } else {
            self.push(cp as u16);
        }
    }
}

/// The byte that `input[i..]` unescapes to first, and where the rest starts.
#[inline]
fn next_unescaped(input: &[u8], i: usize) -> (u8, usize) {
    if input[i] == b'%' {
        let mut j = i;
        return match decode_escaped(input, &mut j) {
            Some(b) => (b, j + 1),
            None => (b'%', i + 1),
        };
    }
    (input[i], i + 1)
}

/// `DecodeUrlEscapeSequences()`: unescapes `%XX` sequences and decodes the
/// result as UTF-8. Ill-formed UTF-8 becomes U+FFFD when `utf8_only`;
/// otherwise every unescaped byte is output as the code point of the same
/// value (isomorphic decoding).
///
/// Unlike the C++ it replaces, this decodes in one pass straight from the
/// input, without a buffer of unescaped bytes.
pub fn decode_url_escape_sequences<S: DecodeSink>(input: &[u8], utf8_only: bool, out: &mut S) {
    let start = out.len();
    let mut i = 0;
    while i < input.len() {
        let (b, next) = next_unescaped(input, i);
        if b < 0x80 {
            out.ascii(b);
            i = next;
            continue;
        }
        // A UTF-8 sequence is at most 4 bytes: decode from a window of the
        // next (up to) 4 unescaped bytes.
        let mut window = [0u8; 4];
        let mut ends = [0usize; 4];
        let (mut n, mut j) = (0, i);
        while n < 4 && j < input.len() {
            let (byte, after) = next_unescaped(input, j);
            window[n] = byte;
            ends[n] = after;
            n += 1;
            j = after;
        }
        let mut last = 0;
        let (cp, valid) = u8::read_char_lossy(&window[..n], &mut last);
        if valid || utf8_only {
            out.code_point(cp);
            i = ends[last];
            continue;
        }
        // Not UTF-8: start over, mapping each byte to itself.
        out.truncate(start);
        let mut i = 0;
        while i < input.len() {
            let (b, next) = next_unescaped(input, i);
            if b < 0x80 {
                out.ascii(b);
            } else {
                out.code_point(b as u32);
            }
            i = next;
        }
        return;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard(s: &[u8]) -> bool {
        matches!(s, b"http" | b"https" | b"file" | b"ftp" | b"ws" | b"wss" | b"filesystem")
    }

    fn base_of(spec: &str) -> Base {
        // A tiny parser for the canonical bases used below:
        // scheme://host/path?query#ref or scheme:path.
        let s = spec.as_bytes();
        let colon = s.iter().position(|&c| c == b':').unwrap();
        let mut b = Base { scheme: Component::range(0, colon), ..Default::default() };
        let mut i = colon + 1;
        if s[i..].starts_with(b"//") {
            let host_begin = i + 2;
            let host_end = s[host_begin..]
                .iter()
                .position(|&c| matches!(c, b'/' | b'?' | b'#'))
                .map_or(s.len(), |p| host_begin + p);
            b.host = Component::range(host_begin, host_end);
            i = host_end;
        }
        let (p, q, r) = parse_path(&s[i..]);
        b.path = p.offset(i);
        b.query = q.offset(i);
        b.ref_ = r.offset(i);
        b.length = if b.ref_.is_valid() {
            b.ref_.end()
        } else if b.query.is_valid() {
            b.query.end()
        } else if b.path.is_valid() {
            b.path.end()
        } else {
            s.len() as i32
        };
        b.before_path = if b.path.is_valid() { b.path.begin } else { i as i32 };
        b.is_file = spec.starts_with("file:");
        b
    }

    fn resolve(base: &str, rel: &str) -> (String, Resolved) {
        let b = base_of(base);
        let rel16: Vec<u16> = rel.encode_utf16().collect();
        let mut buf = [0u8; 256];
        let mut out = Out::new(&mut buf, 0);
        let mut std = standard;
        let hier = b.scheme.is_nonempty();
        let comp = is_relative_url(base.as_bytes(), b.scheme, &rel16, hier, &mut std, false)
            .unwrap()
            .unwrap();
        let r = resolve_relative_url(
            base.as_bytes(),
            &b,
            &rel16,
            comp,
            false,
            Features::default(),
            false,
            0,
            &mut out,
        );
        let n = out.finish();
        (String::from_utf8(buf[..n].to_vec()).unwrap(), r)
    }

    #[test]
    fn relative_paths() {
        let base = "http://host/a/b/c?q#r";
        assert_eq!(resolve(base, "d").0, "http://host/a/b/d");
        assert_eq!(resolve(base, "../d").0, "http://host/a/d");
        assert_eq!(resolve(base, "/x/./y/../z").0, "http://host/x/z");
        assert_eq!(resolve(base, "?n").0, "http://host/a/b/c?n");
        assert_eq!(resolve(base, "#f").0, "http://host/a/b/c?q#f");
        assert_eq!(resolve(base, "d?e#f g").0, "http://host/a/b/d?e#f%20g");
        assert_eq!(resolve(base, "").0, "http://host/a/b/c?q");
        assert_eq!(resolve(base, "http:d").0, "http://host/a/b/d");
        assert_eq!(resolve(base, "d\u{e9}").0, "http://host/a/b/d%C3%A9");
        let (s, r) = resolve(base, "d?e#f");
        assert_eq!(r.path.on(s.as_bytes()), b"/a/b/d");
        assert_eq!(r.query.on(s.as_bytes()), b"e");
        assert_eq!(r.ref_.on(s.as_bytes()), b"f");
    }

    #[test]
    fn non_special_bases() {
        assert_eq!(resolve("git://host", "path").0, "git://host/path");
        assert_eq!(resolve("git:/", "/.//path").0, "git:/.//path");
        let (s, r) = resolve("git:/a/b", "c");
        assert_eq!(s, "git:/a/c");
        assert_eq!(r.path.on(s.as_bytes()), b"/a/c");
    }

    #[test]
    fn dispatch() {
        let b = base_of("http://host/a");
        let mut buf = [0u8; 64];
        let rel = b"//other/x";
        let r = resolve_relative_url(
            b"http://host/a",
            &b,
            rel,
            Component::range(0, rel.len()),
            false,
            Features::default(),
            false,
            0,
            &mut Out::new(&mut buf, 0),
        );
        assert_eq!(r.action, Action::RelativeHost);
        let f = base_of("file:///a");
        let r = resolve_relative_url(
            b"file:///a",
            &f,
            rel,
            Component::range(0, rel.len()),
            false,
            Features::default(),
            false,
            0,
            &mut Out::new(&mut buf, 0),
        );
        assert_eq!(r.action, Action::AbsoluteFile);
    }

    #[test]
    fn converter_defers_query() {
        let base = "http://host/a/b";
        let b = base_of(base);
        let rel = b"c?q#r";
        let mut buf = [0u8; 64];
        let mut out = Out::new(&mut buf, 0);
        let r = resolve_relative_url(
            base.as_bytes(),
            &b,
            rel,
            Component::range(0, rel.len()),
            true,
            Features::default(),
            false,
            0,
            &mut out,
        );
        assert_eq!(
            r.action,
            Action::NeedsQueryAndRef { query: Component::new(2, 1), ref_: Component::new(4, 1) }
        );
        let n = out.finish();
        assert_eq!(&buf[..n], b"http://host/a/c");
    }

    #[test]
    fn output_overflow_reports_size() {
        let base = "http://host/a/b";
        let b = base_of(base);
        let rel = b"cccccccccc";
        let mut buf = [0u8; 8];
        let mut out = Out::new(&mut buf, 0);
        resolve_relative_url(
            base.as_bytes(),
            &b,
            rel,
            Component::range(0, rel.len()),
            false,
            Features::default(),
            false,
            0,
            &mut out,
        );
        assert_eq!(out.finish(), "http://host/a/cccccccccc".len());
    }

    #[test]
    fn relative_detection() {
        let mut std = standard;
        let base = b"http://host/";
        let scheme = Component::new(0, 4);
        let rel = |s: &str, std: &mut dyn FnMut(&[u8]) -> bool| {
            is_relative_url(base, scheme, s.as_bytes(), true, std, false)
        };
        assert_eq!(rel("foo", &mut std), Some(Some(Component::new(0, 3))));
        assert_eq!(rel("  foo ", &mut std), Some(Some(Component::new(2, 3))));
        assert_eq!(rel("https://x", &mut std), Some(None));
        assert_eq!(rel("HTTP:foo", &mut std), Some(Some(Component::new(5, 3))));
        assert_eq!(rel("http://x", &mut std), Some(None));
        assert_eq!(rel("1http:x", &mut std), Some(Some(Component::new(0, 7))));
        assert_eq!(rel(":x", &mut std), Some(Some(Component::new(0, 2))));
        assert_eq!(
            is_relative_url(b"data:x", Component::new(0, 4), b"foo", false, &mut std, false),
            None
        );
        assert_eq!(
            is_relative_url(b"data:x", Component::new(0, 4), b"#f:g", false, &mut std, false),
            Some(Some(Component::new(0, 4)))
        );
        // Windows drive letters and UNC paths are absolute there.
        assert_eq!(is_relative_url(base, scheme, b"c:\\x", true, &mut std, true), Some(None));
    }

    #[test]
    fn schemes() {
        assert!(compare_scheme_component(b"HTTP://x", Component::new(0, 4), b"http"));
        assert!(!compare_scheme_component(b"https://x", Component::new(0, 5), b"http"));
        assert!(compare_scheme_component(b"x", Component::INVALID, b""));
        assert_eq!(
            find_and_compare_scheme(b" Http:x", b"http"),
            (Some(Component::new(1, 4)), true)
        );
        assert_eq!(
            find_and_compare_scheme(b"ht\ttp:x", b"http"),
            (Some(Component::new(0, 4)), true)
        );
        assert_eq!(
            find_and_compare_scheme(b"\t h\nt:x", b"ht"),
            (Some(Component::new(1, 2)), true)
        );
        assert_eq!(
            find_and_compare_scheme(b"\ndata:x\ty", b"data"),
            (Some(Component::new(0, 4)), true)
        );
        assert_eq!(find_and_compare_scheme(b"nocolon", b""), (None, false));
        assert_eq!(find_and_compare_scheme(b"\t:x", b""), (Some(Component::new(0, 0)), true));
    }

    #[test]
    fn domains() {
        assert!(domain_is(b"www.google.com", b"google.com"));
        assert!(domain_is(b"google.com.", b"google.com"));
        assert!(domain_is(b"google.com", b"google.com"));
        assert!(!domain_is(b"www.iamnotgoogle.com", b"google.com"));
        assert!(domain_is(b"www.google.com", b".com"));
        assert!(!domain_is(b"", b"com"));
        assert!(!domain_is(b"com", b"www.com"));
    }

    #[test]
    fn ip_addresses() {
        assert!(host_is_ip_address(b"192.168.0.1"));
        assert!(host_is_ip_address(b"[::1]"));
        assert!(!host_is_ip_address(b"example.com"));
    }

    fn encode(s: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; s.len() * 3];
        let mut out = Out::new(&mut buf, 0);
        encode_uri_component(s, &mut out);
        let n = out.finish();
        buf.truncate(n);
        buf
    }

    #[test]
    fn encoding() {
        assert_eq!(encode(b"a b/c~'"), b"a%20b%2Fc~%27");
        assert_eq!(encode(b"\xff"), b"%FF");
        assert!(has_invalid_url_escape_sequences(b"%2"));
        assert!(has_invalid_url_escape_sequences(b"%zz"));
        assert!(!has_invalid_url_escape_sequences(b"%2f%41"));
    }

    fn decode16(s: &[u8], utf8_only: bool) -> Vec<u16> {
        let mut buf = vec![0u16; s.len()];
        let mut out = Out16::new(&mut buf);
        decode_url_escape_sequences(s, utf8_only, &mut out);
        let n = out.finish();
        buf.truncate(n);
        buf
    }

    fn decode8(s: &[u8], utf8_only: bool) -> Vec<u8> {
        let mut buf = vec![0u8; s.len() * 3];
        let mut out = Out::new(&mut buf, 0);
        decode_url_escape_sequences(s, utf8_only, &mut out);
        let n = out.finish();
        buf.truncate(n);
        buf
    }

    #[test]
    fn decoding() {
        assert_eq!(decode16(b"a%20b%", true), "a b%".encode_utf16().collect::<Vec<_>>());
        assert_eq!(decode16(b"%C3%A9", true), "\u{e9}".encode_utf16().collect::<Vec<_>>());
        assert_eq!(decode16(b"%F0%9F%98%80", true), "\u{1F600}".encode_utf16().collect::<Vec<_>>());
        assert_eq!(decode16(b"%C3\xA9", true), "\u{e9}".encode_utf16().collect::<Vec<_>>());
        assert_eq!(decode16(b"a%FFb", true), "a\u{FFFD}b".encode_utf16().collect::<Vec<_>>());
        assert_eq!(decode16(b"%C3%A9%FF", false), vec![0xC3, 0xA9, 0xFF]);
        assert_eq!(decode8(b"a%FFb", true), "a\u{FFFD}b".as_bytes());
        assert_eq!(decode8(b"%C3%A9", false), "\u{e9}".as_bytes());
        assert_eq!(decode8(b"%E9", false), "\u{e9}".as_bytes());
    }
}
