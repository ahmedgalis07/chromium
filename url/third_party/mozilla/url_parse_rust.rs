// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust URL parser in `url_parse_core.rs` to the
//! C++ API in url_parse.h. Everything is passed by value; nothing allocates.
//! Each function has an 8-bit and a 16-bit variant.

use url_parse_core as core;
use url_parse_core::ParserMode;

#[cxx::bridge(namespace = "url::parse_rust")]
mod ffi {
    /// `url::Component`.
    #[derive(Clone, Copy)]
    struct Comp {
        begin: i32,
        len: i32,
    }

    /// The parser-written fields of `url::Parsed`.
    #[derive(Clone, Copy)]
    struct ParsedRs {
        scheme: Comp,
        username: Comp,
        password: Comp,
        host: Comp,
        port: Comp,
        path: Comp,
        query: Comp,
        ref_: Comp,
        has_opaque_path: bool,
    }

    /// A filesystem: URL and, when `has_inner`, its inner URL.
    struct FileSystemParsedRs {
        outer: ParsedRs,
        inner: ParsedRs,
        has_inner: bool,
    }

    struct SchemeRs {
        found: bool,
        scheme: Comp,
    }

    struct AuthorityRs {
        username: Comp,
        password: Comp,
        host: Comp,
        port: Comp,
    }

    struct PathRs {
        path: Comp,
        query: Comp,
        ref_: Comp,
    }

    /// `found` is `ExtractQueryKeyValue()`'s return value; the rest is only
    /// set when it is true.
    struct QueryKeyValueRs {
        found: bool,
        query: Comp,
        key: Comp,
        value: Comp,
    }

    extern "Rust" {
        unsafe fn extract_scheme8(url: *const u8, url_len: usize) -> SchemeRs;
        unsafe fn extract_scheme16(url: *const u16, url_len: usize) -> SchemeRs;
        /// `special` selects `ParserMode::kSpecialURL`.
        unsafe fn parse_authority8(
            spec: *const u8,
            spec_len: usize,
            auth: Comp,
            special: bool,
        ) -> AuthorityRs;
        unsafe fn parse_authority16(
            spec: *const u16,
            spec_len: usize,
            auth: Comp,
            special: bool,
        ) -> AuthorityRs;
        unsafe fn parse_port8(spec: *const u8, spec_len: usize, port: Comp) -> i32;
        unsafe fn parse_port16(spec: *const u16, spec_len: usize, port: Comp) -> i32;
        unsafe fn parse_path8(spec: *const u8, spec_len: usize, path: Comp) -> PathRs;
        unsafe fn parse_path16(spec: *const u16, spec_len: usize, path: Comp) -> PathRs;
        unsafe fn extract_file_name8(spec: *const u8, spec_len: usize, path: Comp) -> Comp;
        unsafe fn extract_file_name16(spec: *const u16, spec_len: usize, path: Comp) -> Comp;
        unsafe fn extract_query_key_value8(
            spec: *const u8,
            spec_len: usize,
            query: Comp,
        ) -> QueryKeyValueRs;
        unsafe fn extract_query_key_value16(
            spec: *const u16,
            spec_len: usize,
            query: Comp,
        ) -> QueryKeyValueRs;

        unsafe fn parse_standard_url8(url: *const u8, url_len: usize) -> ParsedRs;
        unsafe fn parse_standard_url16(url: *const u16, url_len: usize) -> ParsedRs;
        unsafe fn parse_non_special_url8(
            url: *const u8,
            url_len: usize,
            trim_path_end: bool,
        ) -> ParsedRs;
        unsafe fn parse_non_special_url16(
            url: *const u16,
            url_len: usize,
            trim_path_end: bool,
        ) -> ParsedRs;
        unsafe fn parse_path_url8(url: *const u8, url_len: usize, trim_path_end: bool) -> ParsedRs;
        unsafe fn parse_path_url16(
            url: *const u16,
            url_len: usize,
            trim_path_end: bool,
        ) -> ParsedRs;
        unsafe fn parse_mailto_url8(url: *const u8, url_len: usize) -> ParsedRs;
        unsafe fn parse_mailto_url16(url: *const u16, url_len: usize) -> ParsedRs;
        unsafe fn parse_file_url8(url: *const u8, url_len: usize) -> ParsedRs;
        unsafe fn parse_file_url16(url: *const u16, url_len: usize) -> ParsedRs;
        unsafe fn parse_filesystem_url8(url: *const u8, url_len: usize) -> FileSystemParsedRs;
        unsafe fn parse_filesystem_url16(url: *const u16, url_len: usize) -> FileSystemParsedRs;

        /// Return every field; the caller keeps the ones the C++ function
        /// writes (all but the scheme, and for special URLs also
        /// `has_opaque_path`).
        unsafe fn parse_after_special_scheme8(
            spec: *const u8,
            spec_len: usize,
            after_scheme: usize,
        ) -> ParsedRs;
        unsafe fn parse_after_special_scheme16(
            spec: *const u16,
            spec_len: usize,
            after_scheme: usize,
        ) -> ParsedRs;
        unsafe fn parse_after_non_special_scheme8(
            spec: *const u8,
            spec_len: usize,
            after_scheme: usize,
        ) -> ParsedRs;
        unsafe fn parse_after_non_special_scheme16(
            spec: *const u16,
            spec_len: usize,
            after_scheme: usize,
        ) -> ParsedRs;
    }

    unsafe extern "C++" {
        include!("url/third_party/mozilla/url_parse_rust_callbacks.h");

        /// `url::IsStandard()`, which reads the scheme registry.
        #[cxx_name = "IsStandardScheme8"]
        fn is_standard_scheme8(scheme: &[u8]) -> bool;
        #[cxx_name = "IsStandardScheme16"]
        fn is_standard_scheme16(scheme: &[u16]) -> bool;
    }
}

use ffi::{AuthorityRs, Comp, FileSystemParsedRs, ParsedRs, PathRs, QueryKeyValueRs, SchemeRs};

impl From<Comp> for core::Component {
    #[inline]
    fn from(c: Comp) -> Self {
        core::Component::new(c.begin, c.len)
    }
}

impl From<core::Component> for Comp {
    #[inline]
    fn from(c: core::Component) -> Self {
        Comp { begin: c.begin, len: c.len }
    }
}

impl From<core::Parsed> for ParsedRs {
    #[inline]
    fn from(p: core::Parsed) -> Self {
        ParsedRs {
            scheme: p.scheme.into(),
            username: p.username.into(),
            password: p.password.into(),
            host: p.host.into(),
            port: p.port.into(),
            path: p.path.into(),
            query: p.query.into(),
            ref_: p.ref_.into(),
            has_opaque_path: p.has_opaque_path,
        }
    }
}

/// The `len` units at `ptr`, which the C++ caller guarantees are readable
/// for the duration of the call. `ptr` may be null when `len` is 0.
///
/// The bridge takes a pointer and a length instead of a `&[T]`: constructing
/// a `rust::Slice` in C++ is an out-of-line call into Rust, which cost more
/// than parsing a short URL.
#[inline(always)]
unsafe fn units<'a, T>(ptr: *const T, len: usize) -> &'a [T] {
    if len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }
}

fn mode(special: bool) -> ParserMode {
    if special {
        ParserMode::SpecialUrl
    } else {
        ParserMode::NonSpecialUrl
    }
}

fn extract_scheme<T: core::Unit>(url: &[T]) -> SchemeRs {
    match core::extract_scheme(url) {
        Some(s) => SchemeRs { found: true, scheme: s.into() },
        None => SchemeRs { found: false, scheme: core::Component::INVALID.into() },
    }
}

fn parse_authority<T: core::Unit>(spec: &[T], auth: Comp, special: bool) -> AuthorityRs {
    let a = core::parse_authority(spec, auth.into(), mode(special));
    AuthorityRs {
        username: a.username.into(),
        password: a.password.into(),
        host: a.host.into(),
        port: a.port.into(),
    }
}

fn parse_path<T: core::Unit>(spec: &[T], path: Comp) -> PathRs {
    let p = core::parse_path(spec, path.into());
    PathRs { path: p.path.into(), query: p.query.into(), ref_: p.ref_.into() }
}

fn extract_query_key_value<T: core::Unit>(spec: &[T], query: Comp) -> QueryKeyValueRs {
    let mut q: core::Component = query.into();
    match core::extract_query_key_value(spec, &mut q) {
        Some((key, value)) => {
            QueryKeyValueRs { found: true, query: q.into(), key: key.into(), value: value.into() }
        }
        None => {
            let none = core::Component::INVALID.into();
            QueryKeyValueRs { found: false, query, key: none, value: none }
        }
    }
}

fn filesystem(p: (core::Parsed, Option<core::Parsed>)) -> FileSystemParsedRs {
    FileSystemParsedRs {
        outer: p.0.into(),
        inner: p.1.unwrap_or_default().into(),
        has_inner: p.1.is_some(),
    }
}

fn after_special<T: core::Unit>(spec: &[T], after_scheme: usize) -> ParsedRs {
    let mut p = core::Parsed::default();
    core::parse_after_special_scheme(spec, after_scheme, &mut p);
    p.into()
}

fn after_non_special<T: core::Unit>(spec: &[T], after_scheme: usize) -> ParsedRs {
    let mut p = core::Parsed::default();
    core::parse_after_non_special_scheme(spec, after_scheme, &mut p);
    p.into()
}

unsafe fn extract_scheme8(url: *const u8, url_len: usize) -> SchemeRs {
    let url = unsafe { units(url, url_len) };
    extract_scheme(url)
}
unsafe fn extract_scheme16(url: *const u16, url_len: usize) -> SchemeRs {
    let url = unsafe { units(url, url_len) };
    extract_scheme(url)
}
unsafe fn parse_authority8(
    spec: *const u8,
    spec_len: usize,
    auth: Comp,
    special: bool,
) -> AuthorityRs {
    let spec = unsafe { units(spec, spec_len) };
    parse_authority(spec, auth, special)
}
unsafe fn parse_authority16(
    spec: *const u16,
    spec_len: usize,
    auth: Comp,
    special: bool,
) -> AuthorityRs {
    let spec = unsafe { units(spec, spec_len) };
    parse_authority(spec, auth, special)
}
unsafe fn parse_port8(spec: *const u8, spec_len: usize, port: Comp) -> i32 {
    let spec = unsafe { units(spec, spec_len) };
    core::parse_port(spec, port.into())
}
unsafe fn parse_port16(spec: *const u16, spec_len: usize, port: Comp) -> i32 {
    let spec = unsafe { units(spec, spec_len) };
    core::parse_port(spec, port.into())
}
unsafe fn parse_path8(spec: *const u8, spec_len: usize, path: Comp) -> PathRs {
    let spec = unsafe { units(spec, spec_len) };
    parse_path(spec, path)
}
unsafe fn parse_path16(spec: *const u16, spec_len: usize, path: Comp) -> PathRs {
    let spec = unsafe { units(spec, spec_len) };
    parse_path(spec, path)
}
unsafe fn extract_file_name8(spec: *const u8, spec_len: usize, path: Comp) -> Comp {
    let spec = unsafe { units(spec, spec_len) };
    core::extract_file_name(spec, path.into()).into()
}
unsafe fn extract_file_name16(spec: *const u16, spec_len: usize, path: Comp) -> Comp {
    let spec = unsafe { units(spec, spec_len) };
    core::extract_file_name(spec, path.into()).into()
}
unsafe fn extract_query_key_value8(
    spec: *const u8,
    spec_len: usize,
    query: Comp,
) -> QueryKeyValueRs {
    let spec = unsafe { units(spec, spec_len) };
    extract_query_key_value(spec, query)
}
unsafe fn extract_query_key_value16(
    spec: *const u16,
    spec_len: usize,
    query: Comp,
) -> QueryKeyValueRs {
    let spec = unsafe { units(spec, spec_len) };
    extract_query_key_value(spec, query)
}
unsafe fn parse_standard_url8(url: *const u8, url_len: usize) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_standard_url(url).into()
}
unsafe fn parse_standard_url16(url: *const u16, url_len: usize) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_standard_url(url).into()
}
unsafe fn parse_non_special_url8(url: *const u8, url_len: usize, trim_path_end: bool) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_non_special_url(url, trim_path_end).into()
}
unsafe fn parse_non_special_url16(
    url: *const u16,
    url_len: usize,
    trim_path_end: bool,
) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_non_special_url(url, trim_path_end).into()
}
unsafe fn parse_path_url8(url: *const u8, url_len: usize, trim_path_end: bool) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_path_url(url, trim_path_end).into()
}
unsafe fn parse_path_url16(url: *const u16, url_len: usize, trim_path_end: bool) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_path_url(url, trim_path_end).into()
}
unsafe fn parse_mailto_url8(url: *const u8, url_len: usize) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_mailto_url(url).into()
}
unsafe fn parse_mailto_url16(url: *const u16, url_len: usize) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_mailto_url(url).into()
}
unsafe fn parse_file_url8(url: *const u8, url_len: usize) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_file_url(url).into()
}
unsafe fn parse_file_url16(url: *const u16, url_len: usize) -> ParsedRs {
    let url = unsafe { units(url, url_len) };
    core::parse_file_url(url).into()
}
unsafe fn parse_filesystem_url8(url: *const u8, url_len: usize) -> FileSystemParsedRs {
    let url = unsafe { units(url, url_len) };
    filesystem(core::parse_filesystem_url(url, ffi::is_standard_scheme8))
}
unsafe fn parse_filesystem_url16(url: *const u16, url_len: usize) -> FileSystemParsedRs {
    let url = unsafe { units(url, url_len) };
    filesystem(core::parse_filesystem_url(url, ffi::is_standard_scheme16))
}
unsafe fn parse_after_special_scheme8(
    spec: *const u8,
    spec_len: usize,
    after_scheme: usize,
) -> ParsedRs {
    let spec = unsafe { units(spec, spec_len) };
    after_special(spec, after_scheme)
}
unsafe fn parse_after_special_scheme16(
    spec: *const u16,
    spec_len: usize,
    after_scheme: usize,
) -> ParsedRs {
    let spec = unsafe { units(spec, spec_len) };
    after_special(spec, after_scheme)
}
unsafe fn parse_after_non_special_scheme8(
    spec: *const u8,
    spec_len: usize,
    after_scheme: usize,
) -> ParsedRs {
    let spec = unsafe { units(spec, spec_len) };
    after_non_special(spec, after_scheme)
}
unsafe fn parse_after_non_special_scheme16(
    spec: *const u16,
    spec_len: usize,
    after_scheme: usize,
) -> ParsedRs {
    let spec = unsafe { units(spec, spec_len) };
    after_non_special(spec, after_scheme)
}
