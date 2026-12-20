// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust URL component canonicalizers in
//! `url_canon_core.rs`, and the relative URL resolution and URL utilities in
//! `url_util_core.rs`, to the C++ in `url/url_canon_*.cc` and
//! `url/url_util.cc`.
//!
//! C++ owns all memory. Each function that writes output takes the writable
//! tail of a `CanonOutput` buffer and returns how many bytes it wrote. A
//! return value larger than the buffer means the output did not fit: C++
//! grows the buffer to at least that size and calls again (see
//! `AppendWithRust()` in url_canon_rust_support.h).

use url_canon_core::{CanonMode, Family, Features, HostCtx, Out, PortOutcome, Unit, Whitespace};

#[cxx::bridge(namespace = "url::canon_rust")]
mod ffi {
    /// Output length (see the module comment) and whether the input was
    /// valid.
    struct CanonResult {
        len: usize,
        success: bool,
    }

    /// Mirrors `url::CanonHostInfo`; `out_host_*` is a `url::Component`.
    struct HostInfo {
        family: u8,
        num_ipv4_components: i32,
        address: [u8; 16],
        out_host_begin: i32,
        out_host_len: i32,
    }

    struct PortResult {
        len: usize,
        success: bool,
        /// False when the port is left out of the output entirely.
        written: bool,
    }

    struct WhitespaceResult {
        /// 0: use the input as is. 1: use the input from `value` on.
        /// 2: the output holds `value` units.
        kind: u8,
        value: usize,
        potentially_dangling_markup: bool,
    }

    /// Mirrors `url::Component`.
    #[derive(Clone, Copy)]
    struct Comp {
        begin: i32,
        len: i32,
    }

    /// The parts of the base URL's `url::Parsed` that resolution needs.
    struct ResolveBase {
        scheme: Comp,
        host: Comp,
        path: Comp,
        query: Comp,
        ref_: Comp,
        /// `Parsed::Length()`.
        length: i32,
        /// `Parsed::CountCharactersBefore(Parsed::PATH, false)`.
        before_path: i32,
        has_inner_parsed: bool,
        is_file: bool,
    }

    /// The result of `resolve_relative_url*()`. Components are in the
    /// coordinates of the whole output; each replaces the base's only if its
    /// `set_*` flag is true.
    struct ResolveResult {
        /// One of `kResolve*` in url_canon_rust_support.h.
        action: u8,
        success: bool,
        set_path: bool,
        path: Comp,
        set_query: bool,
        query: Comp,
        set_ref: bool,
        ref_: Comp,
        /// For `kResolveNeedsQueryAndRef`: the query and ref to canonicalize,
        /// in the coordinates of the relative part.
        rel_query: Comp,
        rel_ref: Comp,
    }

    struct RelativeResult {
        /// False if the URL can't be resolved against the base.
        ok: bool,
        is_relative: bool,
        /// The relative part of the input, when `is_relative`.
        relative: Comp,
        // Only set by `classify_relative*()`:
        base_is_authority_based: bool,
        is_hierarchical_base: bool,
        base_is_file: bool,
    }

    struct SchemeResult {
        found: bool,
        scheme: Comp,
        matches: bool,
    }

    extern "Rust" {
        // `mode` is a `url::CanonMode`; `features` is a bit set of
        // `kFeature*` in url_canon_rust_support.h.
        fn path8(path: &[u8], mode: u8, features: u8, out: &mut [u8]) -> CanonResult;
        fn path16(path: &[u16], mode: u8, features: u8, out: &mut [u8]) -> CanonResult;
        /// `out[..prefix_len]` is earlier output, starting at the path's
        /// first byte, that ".." may back up over.
        fn partial_path8(
            path: &[u8],
            mode: u8,
            features: u8,
            out: &mut [u8],
            prefix_len: usize,
        ) -> CanonResult;
        fn partial_path16(
            path: &[u16],
            mode: u8,
            features: u8,
            out: &mut [u8],
            prefix_len: usize,
        ) -> CanonResult;

        /// `AppendStringOfType()`; `char_type` is `CHAR_QUERY` or
        /// `CHAR_USERINFO`.
        fn string_of_type8(source: &[u8], char_type: u8, out: &mut [u8]) -> usize;
        fn string_of_type16(source: &[u16], char_type: u8, out: &mut [u8]) -> usize;
        fn raw_8bit_query(source: &[u8], out: &mut [u8]) -> usize;
        fn invalid_narrow8(source: &[u8], out: &mut [u8]) -> usize;
        fn invalid_narrow16(source: &[u16], out: &mut [u8]) -> usize;

        /// Writes the scheme and its ':'.
        fn scheme8(source: &[u8], out: &mut [u8]) -> CanonResult;
        fn scheme16(source: &[u16], out: &mut [u8]) -> CanonResult;
        /// Writes the ref without its '#'.
        fn ref8(source: &[u8], out: &mut [u8]) -> usize;
        fn ref16(source: &[u16], out: &mut [u8]) -> usize;
        /// Writes ':' and the port, unless the port is left out.
        fn port8(source: &[u8], default_port: i32, out: &mut [u8]) -> PortResult;
        fn port16(source: &[u16], default_port: i32, out: &mut [u8]) -> PortResult;

        fn utf16_to_utf8(source: &[u16], out: &mut [u8]) -> CanonResult;
        /// `out` must be at least `source.len()` long.
        fn utf8_to_utf16(source: &[u8], out: &mut [u16]) -> CanonResult;

        /// `out` must be at least `source.len()` long.
        fn whitespace8(source: &[u8], out: &mut [u8]) -> WhitespaceResult;
        fn whitespace16(source: &[u16], out: &mut [u16]) -> WhitespaceResult;

        /// `DoHost()` for a non-empty host. `info` is read and updated.
        fn host8(host: &[u8], mode: u8, features: u8, out: &mut [u8], info: &mut HostInfo)
            -> usize;
        fn host16(
            host: &[u16],
            mode: u8,
            features: u8,
            out: &mut [u8],
            info: &mut HostInfo,
        ) -> usize;
        fn host_substring8(host: &[u8], features: u8, out: &mut [u8]) -> CanonResult;
        fn host_substring16(host: &[u16], features: u8, out: &mut [u8]) -> CanonResult;

        fn ip_address8(host: &[u8], out: &mut [u8], info: &mut HostInfo) -> usize;
        fn ip_address16(host: &[u16], out: &mut [u8], info: &mut HostInfo) -> usize;
        fn ipv6_address8(host: &[u8], out: &mut [u8], info: &mut HostInfo) -> usize;
        fn ipv6_address16(host: &[u16], out: &mut [u8], info: &mut HostInfo) -> usize;
        fn append_ipv4_address(address: &[u8], out: &mut [u8]) -> usize;
        fn append_ipv6_address(address: &[u8], out: &mut [u8]) -> usize;

        // Relative URLs (url_canon_relative.cc).
        fn is_relative_url8(
            base: &[u8],
            base_scheme: Comp,
            input: &[u8],
            hierarchical: bool,
        ) -> RelativeResult;
        fn is_relative_url16(
            base: &[u8],
            base_scheme: Comp,
            input: &[u16],
            hierarchical: bool,
        ) -> RelativeResult;
        /// `IsRelativeUrl()` plus the facts about the base that
        /// `ResolveRelative()` needs.
        fn classify_relative8(
            base: &[u8],
            base_scheme: Comp,
            base_has_opaque_path: bool,
            relative: &[u8],
        ) -> RelativeResult;
        fn classify_relative16(
            base: &[u8],
            base_scheme: Comp,
            base_has_opaque_path: bool,
            relative: &[u16],
        ) -> RelativeResult;
        /// `out_offset` is where `out` starts in the whole output.
        fn resolve_relative_url8(
            base_url: &[u8],
            base: &ResolveBase,
            relative: &[u8],
            relative_component: Comp,
            has_converter: bool,
            features: u8,
            out_offset: usize,
            out: &mut [u8],
            result: &mut ResolveResult,
        ) -> usize;
        fn resolve_relative_url16(
            base_url: &[u8],
            base: &ResolveBase,
            relative: &[u16],
            relative_component: Comp,
            has_converter: bool,
            features: u8,
            out_offset: usize,
            out: &mut [u8],
            result: &mut ResolveResult,
        ) -> usize;

        // url_util.cc.
        /// Case-insensitive comparison of a non-empty scheme with the
        /// lower-case `compare_to`.
        fn scheme_equals8(scheme: &[u8], compare_to: &[u8]) -> bool;
        fn scheme_equals16(scheme: &[u16], compare_to: &[u8]) -> bool;
        fn find_and_compare_scheme8(spec: &[u8], compare: &[u8]) -> SchemeResult;
        fn find_and_compare_scheme16(spec: &[u16], compare: &[u8]) -> SchemeResult;
        fn domain_is(canonical_host: &[u8], canonical_domain: &[u8]) -> bool;
        fn host_is_ip_address(host: &[u8]) -> bool;
        fn encode_uri_component(input: &[u8], out: &mut [u8]) -> usize;
        fn has_invalid_url_escape_sequences(input: &[u8]) -> bool;
        /// `DecodeUrlEscapeSequences()` to UTF-16. `out` must be at least
        /// `input.len()` long, which is always enough.
        fn decode_url_escape_sequences16(input: &[u8], utf8_only: bool, out: &mut [u16]) -> usize;
        /// The same, to UTF-8.
        fn decode_url_escape_sequences8(input: &[u8], utf8_only: bool, out: &mut [u8]) -> usize;
    }

    unsafe extern "C++" {
        include!("url/url_canon_rust_idn.h");

        /// `url::IDNToASCII()`, which uses ICU. Appends to `out`.
        #[rust_name = "idn_to_ascii"]
        fn IdnToAscii(source: &[u16], out: &mut Vec<u16>) -> bool;

        /// `url::IsStandard()`, which reads the scheme registry.
        #[rust_name = "scheme_is_standard"]
        fn SchemeIsStandard(scheme: &[u8]) -> bool;
    }
}

use ffi::{
    CanonResult, Comp, HostInfo, PortResult, RelativeResult, ResolveBase, ResolveResult,
    SchemeResult, WhitespaceResult,
};
use url_util_core::{Action, Component};

fn mode(m: u8) -> CanonMode {
    match m {
        0 => CanonMode::Special,
        1 => CanonMode::NonSpecial,
        _ => CanonMode::File,
    }
}

fn features(f: u8) -> Features {
    Features {
        preserve_percent_encoded_dot_in_path: f & 1 != 0,
        non_special_leading_slash_handling: f & 2 != 0,
        disallow_space_in_host: f & 4 != 0,
    }
}

/// Runs `f` on a fresh `Out` over `out` and returns its final length.
fn write(out: &mut [u8], f: impl FnOnce(&mut Out<'_>)) -> usize {
    let mut o = Out::new(out, 0);
    f(&mut o);
    o.finish()
}

fn write_ok(out: &mut [u8], f: impl FnOnce(&mut Out<'_>) -> bool) -> CanonResult {
    let mut o = Out::new(out, 0);
    let success = f(&mut o);
    CanonResult { len: o.finish(), success }
}

fn path<T: Unit>(p: &[T], m: u8, f: u8, out: &mut [u8]) -> CanonResult {
    write_ok(out, |o| url_canon_core::canonicalize_path(p, mode(m), features(f), o))
}
fn path8(p: &[u8], m: u8, f: u8, out: &mut [u8]) -> CanonResult {
    path(p, m, f, out)
}
fn path16(p: &[u16], m: u8, f: u8, out: &mut [u8]) -> CanonResult {
    path(p, m, f, out)
}

fn partial_path<T: Unit>(p: &[T], m: u8, f: u8, out: &mut [u8], prefix_len: usize) -> CanonResult {
    let mut o = Out::new(out, prefix_len);
    let success =
        url_canon_core::canonicalize_partial_path_internal(p, 0, mode(m), features(f), &mut o);
    CanonResult { len: o.finish(), success }
}
fn partial_path8(p: &[u8], m: u8, f: u8, out: &mut [u8], prefix_len: usize) -> CanonResult {
    partial_path(p, m, f, out, prefix_len)
}
fn partial_path16(p: &[u16], m: u8, f: u8, out: &mut [u8], prefix_len: usize) -> CanonResult {
    partial_path(p, m, f, out, prefix_len)
}

fn string_of_type8(s: &[u8], ty: u8, out: &mut [u8]) -> usize {
    write(out, |o| url_canon_core::append_string_of_type(s, ty, o))
}
fn string_of_type16(s: &[u16], ty: u8, out: &mut [u8]) -> usize {
    write(out, |o| url_canon_core::append_string_of_type(s, ty, o))
}
fn raw_8bit_query(s: &[u8], out: &mut [u8]) -> usize {
    write(out, |o| url_canon_core::append_raw_8bit_query(s, o))
}
fn invalid_narrow8(s: &[u8], out: &mut [u8]) -> usize {
    write(out, |o| url_canon_core::append_invalid_narrow_string(s, o))
}
fn invalid_narrow16(s: &[u16], out: &mut [u8]) -> usize {
    write(out, |o| url_canon_core::append_invalid_narrow_string(s, o))
}

fn scheme8(s: &[u8], out: &mut [u8]) -> CanonResult {
    write_ok(out, |o| url_canon_core::canonicalize_scheme(s, o))
}
fn scheme16(s: &[u16], out: &mut [u8]) -> CanonResult {
    write_ok(out, |o| url_canon_core::canonicalize_scheme(s, o))
}
fn ref8(s: &[u8], out: &mut [u8]) -> usize {
    write(out, |o| url_canon_core::canonicalize_ref(s, o))
}
fn ref16(s: &[u16], out: &mut [u8]) -> usize {
    write(out, |o| url_canon_core::canonicalize_ref(s, o))
}

fn port<T: Unit>(s: &[T], default_port: i32, out: &mut [u8]) -> PortResult {
    let mut o = Out::new(out, 0);
    match url_canon_core::canonicalize_port(s, default_port, &mut o) {
        PortOutcome::Omitted => PortResult { len: 0, success: true, written: false },
        PortOutcome::Written { success } => PortResult { len: o.finish(), success, written: true },
    }
}
fn port8(s: &[u8], default_port: i32, out: &mut [u8]) -> PortResult {
    port(s, default_port, out)
}
fn port16(s: &[u16], default_port: i32, out: &mut [u8]) -> PortResult {
    port(s, default_port, out)
}

fn utf16_to_utf8(s: &[u16], out: &mut [u8]) -> CanonResult {
    write_ok(out, |o| url_canon_core::convert_utf16_to_utf8(s, o))
}

/// Writes UTF-16 into a slice that the caller made long enough.
struct Slice16<'a> {
    buf: &'a mut [u16],
    len: usize,
}

impl url_canon_core::Sink16 for Slice16<'_> {
    fn push16(&mut self, c: u16) {
        self.buf[self.len] = c;
        self.len += 1;
    }
}

fn utf8_to_utf16(s: &[u8], out: &mut [u16]) -> CanonResult {
    let mut o = Slice16 { buf: out, len: 0 };
    let success = url_canon_core::convert_utf8_to_utf16(s, &mut o);
    CanonResult { len: o.len, success }
}

fn whitespace<T: Unit>(s: &[T], out: &mut [T]) -> WhitespaceResult {
    let mut dangling = false;
    let (kind, value) = match url_canon_core::remove_url_whitespace(s, out, &mut dangling) {
        Whitespace::Unchanged => (0, 0),
        Whitespace::TrimmedFrom(start) => (1, start),
        Whitespace::Removed(n) => (2, n),
    };
    WhitespaceResult { kind, value, potentially_dangling_markup: dangling }
}
fn whitespace8(s: &[u8], out: &mut [u8]) -> WhitespaceResult {
    whitespace(s, out)
}
fn whitespace16(s: &[u16], out: &mut [u16]) -> WhitespaceResult {
    whitespace(s, out)
}

impl HostInfo {
    fn to_core(&self) -> url_canon_core::HostInfo {
        url_canon_core::HostInfo {
            family: match self.family {
                1 => Family::Broken,
                2 => Family::Ipv4,
                3 => Family::Ipv6,
                _ => Family::Neutral,
            },
            num_ipv4_components: self.num_ipv4_components,
            address: self.address,
            out_host_begin: self.out_host_begin,
            out_host_len: self.out_host_len,
        }
    }

    fn set_from_core(&mut self, info: &url_canon_core::HostInfo) {
        self.family = info.family as u8;
        self.num_ipv4_components = info.num_ipv4_components;
        self.address = info.address;
        self.out_host_begin = info.out_host_begin;
        self.out_host_len = info.out_host_len;
    }
}

fn idn(source: &[u16], out: &mut Vec<u16>) -> bool {
    ffi::idn_to_ascii(source, out)
}

fn host<T: Unit>(h: &[T], m: u8, f: u8, out: &mut [u8], info: &mut HostInfo) -> usize {
    let mut core_info = info.to_core();
    let mut idn = idn;
    let mut ctx = HostCtx { mode: mode(m), features: features(f), idn_to_ascii: &mut idn };
    let len = write(out, |o| url_canon_core::canonicalize_host(h, &mut ctx, o, &mut core_info));
    info.set_from_core(&core_info);
    len
}
fn host8(h: &[u8], m: u8, f: u8, out: &mut [u8], info: &mut HostInfo) -> usize {
    host(h, m, f, out, info)
}
fn host16(h: &[u16], m: u8, f: u8, out: &mut [u8], info: &mut HostInfo) -> usize {
    host(h, m, f, out, info)
}

fn host_substring<T: Unit>(h: &[T], f: u8, out: &mut [u8]) -> CanonResult {
    let mut idn = idn;
    let mut ctx =
        HostCtx { mode: CanonMode::Special, features: features(f), idn_to_ascii: &mut idn };
    write_ok(out, |o| url_canon_core::canonicalize_host_substring(h, &mut ctx, o))
}
fn host_substring8(h: &[u8], f: u8, out: &mut [u8]) -> CanonResult {
    host_substring(h, f, out)
}
fn host_substring16(h: &[u16], f: u8, out: &mut [u8]) -> CanonResult {
    host_substring(h, f, out)
}

fn with_info(
    info: &mut HostInfo,
    out: &mut [u8],
    f: impl FnOnce(&mut Out<'_>, &mut url_canon_core::HostInfo),
) -> usize {
    let mut core_info = info.to_core();
    let len = write(out, |o| f(o, &mut core_info));
    info.set_from_core(&core_info);
    len
}
fn ip_address8(h: &[u8], out: &mut [u8], info: &mut HostInfo) -> usize {
    with_info(info, out, |o, i| url_canon_core::canonicalize_ip_address(h, o, i))
}
fn ip_address16(h: &[u16], out: &mut [u8], info: &mut HostInfo) -> usize {
    with_info(info, out, |o, i| url_canon_core::canonicalize_ip_address(h, o, i))
}
fn ipv6_address8(h: &[u8], out: &mut [u8], info: &mut HostInfo) -> usize {
    with_info(info, out, |o, i| {
        url_canon_core::canonicalize_ipv6_address(h, o, i);
    })
}
fn ipv6_address16(h: &[u16], out: &mut [u8], info: &mut HostInfo) -> usize {
    with_info(info, out, |o, i| {
        url_canon_core::canonicalize_ipv6_address(h, o, i);
    })
}
fn append_ipv4_address(address: &[u8], out: &mut [u8]) -> usize {
    write(out, |o| url_canon_core::append_ipv4_address(address, o))
}
fn append_ipv6_address(address: &[u8], out: &mut [u8]) -> usize {
    write(out, |o| url_canon_core::append_ipv6_address(address, o))
}

// ---------------------------------------------------------------------------
// Relative URLs and url_util.cc (url_util_core.rs).
// ---------------------------------------------------------------------------

const WINDOWS: bool = cfg!(windows);

impl From<Comp> for Component {
    fn from(c: Comp) -> Self {
        Component::new(c.begin, c.len)
    }
}

impl From<Component> for Comp {
    fn from(c: Component) -> Self {
        Comp { begin: c.begin, len: c.len }
    }
}

fn is_standard(scheme: &[u8]) -> bool {
    !scheme.is_empty() && ffi::scheme_is_standard(scheme)
}

fn relative_result(relative: Option<Option<Component>>) -> RelativeResult {
    RelativeResult {
        ok: relative.is_some(),
        is_relative: matches!(relative, Some(Some(_))),
        relative: relative.flatten().unwrap_or(Component::INVALID).into(),
        base_is_authority_based: false,
        is_hierarchical_base: false,
        base_is_file: false,
    }
}

fn is_relative_url<T: Unit>(base: &[u8], scheme: Comp, input: &[T], hier: bool) -> RelativeResult {
    let mut std = is_standard;
    relative_result(url_util_core::is_relative_url(
        base,
        scheme.into(),
        input,
        hier,
        &mut std,
        WINDOWS,
    ))
}
fn is_relative_url8(base: &[u8], scheme: Comp, input: &[u8], hier: bool) -> RelativeResult {
    is_relative_url(base, scheme, input, hier)
}
fn is_relative_url16(base: &[u8], scheme: Comp, input: &[u16], hier: bool) -> RelativeResult {
    is_relative_url(base, scheme, input, hier)
}

fn classify_relative<T: Unit>(
    base: &[u8],
    scheme: Comp,
    opaque: bool,
    rel: &[T],
) -> RelativeResult {
    let mut std = is_standard;
    let kind =
        url_util_core::classify_relative(base, scheme.into(), opaque, rel, &mut std, WINDOWS);
    RelativeResult {
        base_is_authority_based: kind.base_is_authority_based,
        is_hierarchical_base: kind.is_hierarchical_base,
        base_is_file: kind.base_is_file,
        ..relative_result(kind.relative)
    }
}
fn classify_relative8(base: &[u8], scheme: Comp, opaque: bool, rel: &[u8]) -> RelativeResult {
    classify_relative(base, scheme, opaque, rel)
}
fn classify_relative16(base: &[u8], scheme: Comp, opaque: bool, rel: &[u16]) -> RelativeResult {
    classify_relative(base, scheme, opaque, rel)
}

#[allow(clippy::too_many_arguments)]
fn resolve_relative_url<T: Unit>(
    base_url: &[u8],
    base: &ResolveBase,
    relative: &[T],
    rel: Comp,
    has_converter: bool,
    f: u8,
    out_offset: usize,
    out: &mut [u8],
    result: &mut ResolveResult,
) -> usize {
    let core_base = url_util_core::Base {
        scheme: base.scheme.into(),
        host: base.host.into(),
        path: base.path.into(),
        query: base.query.into(),
        ref_: base.ref_.into(),
        length: base.length,
        before_path: base.before_path,
        has_inner: base.has_inner_parsed,
        is_file: base.is_file,
    };
    let mut o = Out::new(out, 0);
    let r = url_util_core::resolve_relative_url(
        base_url,
        &core_base,
        relative,
        rel.into(),
        has_converter,
        features(f),
        WINDOWS,
        out_offset,
        &mut o,
    );
    let (action, rel_query, rel_ref) = match r.action {
        Action::Done => (0, Component::INVALID, Component::INVALID),
        Action::NeedsQueryAndRef { query, ref_ } => (1, query, ref_),
        Action::AbsoluteFile => (2, Component::INVALID, Component::INVALID),
        Action::RelativeHost => (3, Component::INVALID, Component::INVALID),
    };
    *result = ResolveResult {
        action,
        success: r.success,
        set_path: r.set_path,
        path: r.path.into(),
        set_query: r.set_query,
        query: r.query.into(),
        set_ref: r.set_ref,
        ref_: r.ref_.into(),
        rel_query: rel_query.into(),
        rel_ref: rel_ref.into(),
    };
    o.finish()
}
#[allow(clippy::too_many_arguments)]
fn resolve_relative_url8(
    base_url: &[u8],
    base: &ResolveBase,
    relative: &[u8],
    rel: Comp,
    has_converter: bool,
    f: u8,
    out_offset: usize,
    out: &mut [u8],
    result: &mut ResolveResult,
) -> usize {
    resolve_relative_url(base_url, base, relative, rel, has_converter, f, out_offset, out, result)
}
#[allow(clippy::too_many_arguments)]
fn resolve_relative_url16(
    base_url: &[u8],
    base: &ResolveBase,
    relative: &[u16],
    rel: Comp,
    has_converter: bool,
    f: u8,
    out_offset: usize,
    out: &mut [u8],
    result: &mut ResolveResult,
) -> usize {
    resolve_relative_url(base_url, base, relative, rel, has_converter, f, out_offset, out, result)
}

fn scheme_equals8(scheme: &[u8], compare_to: &[u8]) -> bool {
    url_util_core::eq_ignore_ascii_case(scheme, compare_to)
}
fn scheme_equals16(scheme: &[u16], compare_to: &[u8]) -> bool {
    url_util_core::eq_ignore_ascii_case(scheme, compare_to)
}

fn find_and_compare_scheme<T: Unit>(spec: &[T], compare: &[u8]) -> SchemeResult {
    let (scheme, matches) = url_util_core::find_and_compare_scheme(spec, compare);
    SchemeResult {
        found: scheme.is_some(),
        scheme: scheme.unwrap_or(Component::INVALID).into(),
        matches,
    }
}
fn find_and_compare_scheme8(spec: &[u8], compare: &[u8]) -> SchemeResult {
    find_and_compare_scheme(spec, compare)
}
fn find_and_compare_scheme16(spec: &[u16], compare: &[u8]) -> SchemeResult {
    find_and_compare_scheme(spec, compare)
}

fn domain_is(host: &[u8], domain: &[u8]) -> bool {
    url_util_core::domain_is(host, domain)
}
fn host_is_ip_address(host: &[u8]) -> bool {
    url_util_core::host_is_ip_address(host)
}
fn encode_uri_component(input: &[u8], out: &mut [u8]) -> usize {
    write(out, |o| url_util_core::encode_uri_component(input, o))
}
fn has_invalid_url_escape_sequences(input: &[u8]) -> bool {
    url_util_core::has_invalid_url_escape_sequences(input)
}
fn decode_url_escape_sequences16(input: &[u8], utf8_only: bool, out: &mut [u16]) -> usize {
    let mut o = url_util_core::Out16::new(out);
    url_util_core::decode_url_escape_sequences(input, utf8_only, &mut o);
    o.finish()
}
fn decode_url_escape_sequences8(input: &[u8], utf8_only: bool, out: &mut [u8]) -> usize {
    write(out, |o| url_util_core::decode_url_escape_sequences(input, utf8_only, o))
}
