// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust URL component canonicalizers in
//! `url_canon_core.rs` to the C++ in `url/url_canon_*.cc`.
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
    }

    unsafe extern "C++" {
        include!("url/url_canon_rust_idn.h");

        /// `url::IDNToASCII()`, which uses ICU. Appends to `out`.
        #[rust_name = "idn_to_ascii"]
        fn IdnToAscii(source: &[u16], out: &mut Vec<u16>) -> bool;
    }
}

use ffi::{CanonResult, HostInfo, PortResult, WhitespaceResult};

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
