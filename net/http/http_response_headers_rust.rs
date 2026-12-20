// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust header parsing behind
//! `net/http/http_response_headers.h`.
//!
//! The logic lives in `http_response_headers_core.rs`. This file only maps
//! C++-friendly types onto it. C++ owns every buffer; `parsed_` is shared in
//! place as an array of `ParsedHeader`, so nothing is allocated or copied
//! across the boundary.
//!
//! Buffers cross as plain pointer and length structs (`Bytes`, `Headers`,
//! `Out`) rather than `rust::Slice`, whose constructor and accessors are
//! out-of-line calls into Rust. That made each small lookup, such as
//! `HasHeader()`, measurably slower than the C++ it replaced; with plain
//! structs a call costs one function call.

mod http_response_headers_core;

use http_response_headers_core as core;

#[cxx::bridge(namespace = "net::http_response_headers_rust")]
mod ffi {
    /// One entry of `HttpResponseHeaders::parsed_`: byte offsets into
    /// `raw_headers_`. Same layout as `core::Entry`.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    struct ParsedHeader {
        name_begin: u32,
        name_end: u32,
        value_begin: u32,
        value_end: u32,
    }

    /// A read-only byte string owned by C++.
    #[derive(Clone, Copy)]
    struct Bytes {
        data: *const u8,
        len: usize,
    }

    /// A header block and its index, both owned by C++.
    #[derive(Clone, Copy)]
    struct Headers {
        raw: *const u8,
        raw_len: usize,
        parsed: *const ParsedHeader,
        parsed_len: usize,
    }

    /// A writable buffer owned by C++. May be null with `len` 0.
    #[derive(Clone, Copy)]
    struct Out {
        data: *mut u8,
        len: usize,
    }

    /// A writable array of `ParsedHeader` owned by C++.
    #[derive(Clone, Copy)]
    struct ParsedOut {
        data: *mut ParsedHeader,
        len: usize,
    }

    /// The normalized status line is "HTTP/major.minor" followed by
    /// " 200 OK" (`MissingStatus`), " 200" (`MissingCode`), or " " + code
    /// and, if `text_begin != text_end`, " " + text (`Code`).
    #[repr(u8)]
    enum StatusKind {
        MissingStatus,
        MissingCode,
        Code,
    }

    struct StatusLine {
        major: u16,
        minor: u16,
        kind: StatusKind,
        response_code: i32,
        /// Byte ranges into the input line.
        code_begin: usize,
        code_end: usize,
        text_begin: usize,
        text_end: usize,
    }

    struct CacheControl {
        has_restriction: bool,
        immutable: bool,
        must_revalidate: bool,
        /// Seconds, or -1 if absent.
        max_age: i64,
        stale_while_revalidate: i64,
        pragma_no_cache: bool,
    }

    // Every function is `unsafe`: callers guarantee that each pointer and
    // length describes a live buffer that nothing else writes to during the
    // call.
    extern "Rust" {
        /// `ParseStatusLine()` on the first line of a header block.
        unsafe fn parse_status_line(line: Bytes, has_headers: bool) -> StatusLine;
        /// `ParseStatus()`: a status line after its version, as the Builder
        /// takes it. Ranges are into `status`; `major` and `minor` are 0.
        unsafe fn parse_status(status: Bytes) -> StatusLine;

        /// Indexes the header lines of `raw[start..]` into `out`, and returns
        /// the number of entries. Only the first `out.len` are written; if
        /// the result is larger, call again with a buffer that large.
        unsafe fn index_headers(raw: Bytes, start: usize, out: ParsedOut) -> usize;
        /// The same for a block written by the Builder, whose header lines
        /// have their colons at the `num_colons` offsets in `colons`.
        unsafe fn index_built_headers(
            raw: Bytes,
            start: usize,
            colons: *const u32,
            num_colons: usize,
            out: ParsedOut,
        ) -> usize;

        /// `FindHeader()`; returns `usize::MAX` (`std::string::npos`) if
        /// there is no match.
        unsafe fn find_header(headers: Headers, from: usize, name: Bytes) -> usize;
        unsafe fn has_header_value(headers: Headers, name: Bytes, value: Bytes) -> bool;
        /// `GetNormalizedHeader()`: writes the joined value into `out` if it
        /// fits, and returns its size, or `usize::MAX` if there is no such
        /// header.
        unsafe fn normalized_header(headers: Headers, name: Bytes, out: Out) -> usize;
        unsafe fn cache_control(headers: Headers) -> CacheControl;
        /// Seconds, or -1.
        unsafe fn cache_control_seconds(headers: Headers, directive: Bytes) -> i64;
        /// 0 if neither header says, 1 for keep-alive, 2 for close.
        unsafe fn connection_keep_alive(headers: Headers) -> u8;
        /// The value, or -1.
        unsafe fn parse_age(value: Bytes) -> i64;
        unsafe fn parse_non_negative_int64(value: Bytes) -> i64;
        unsafe fn is_cookie_response_header(name: Bytes) -> bool;

        /// Removes the headers named in `names_nul_terminated` (each name
        /// followed by a NUL) from the block, in place, dropping anything
        /// that is not a header. `headers.raw` must be writable. Returns the
        /// new length.
        unsafe fn remove_headers_in_place(headers: Headers, names_nul_terminated: Bytes) -> usize;
        /// `remove_headers_in_place()` for a single name.
        unsafe fn remove_header_in_place(headers: Headers, name: Bytes) -> usize;

        // Each of these writes a new header block into `out` and returns its
        // size. Only writes if `out` is large enough, so call once with an
        // empty `out` to get the size.
        unsafe fn merge_update(old_headers: Headers, new_headers: Headers, out: Out) -> usize;
        unsafe fn remove_header_line(
            headers: Headers,
            name: Bytes,
            value: Bytes,
            out: Out,
        ) -> usize;
        /// The result is never longer than `headers.raw_len`.
        unsafe fn serialize(headers: Headers, options: i32, out: Out) -> usize;
    }
}

use ffi::{Bytes, Headers, Out, ParsedHeader, ParsedOut};

// `ParsedHeader` and `core::Entry` are both `repr(C)` structs of four `u32`s,
// so an array of one can be viewed as an array of the other.
const _: () = {
    assert!(std::mem::size_of::<ParsedHeader>() == std::mem::size_of::<core::Entry>());
    assert!(std::mem::align_of::<ParsedHeader>() == std::mem::align_of::<core::Entry>());
};

/// `std::slice::from_raw_parts()` that also accepts a null pointer when the
/// length is 0, as an empty C++ string or vector may have.
///
/// SAFETY: `ptr` must be valid for `len` reads for `'a`.
unsafe fn slice<'a, T>(ptr: *const T, len: usize) -> &'a [T] {
    if len == 0 {
        &[]
    } else {
        // SAFETY: Guaranteed by the caller.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }
}

/// SAFETY: `ptr` must be valid for `len` reads and writes for `'a`, and not
/// otherwise accessed.
unsafe fn slice_mut<'a, T>(ptr: *mut T, len: usize) -> &'a mut [T] {
    if len == 0 {
        &mut []
    } else {
        // SAFETY: Guaranteed by the caller.
        unsafe { std::slice::from_raw_parts_mut(ptr, len) }
    }
}

impl Bytes {
    /// SAFETY: See the bridge.
    unsafe fn get<'a>(self) -> &'a [u8] {
        // SAFETY: Guaranteed by the caller.
        unsafe { slice(self.data, self.len) }
    }
}

impl Out {
    /// SAFETY: See the bridge.
    unsafe fn get<'a>(self) -> &'a mut [u8] {
        // SAFETY: Guaranteed by the caller.
        unsafe { slice_mut(self.data, self.len) }
    }
}

impl Headers {
    /// SAFETY: See the bridge.
    unsafe fn raw<'a>(self) -> &'a [u8] {
        // SAFETY: Guaranteed by the caller.
        unsafe { slice(self.raw, self.raw_len) }
    }
    /// SAFETY: See the bridge.
    unsafe fn parsed<'a>(self) -> &'a [core::Entry] {
        // SAFETY: Guaranteed by the caller; the layouts match (see above).
        unsafe { slice(self.parsed.cast(), self.parsed_len) }
    }
}

fn status_line_from(version: (u16, u16), s: core::Status) -> ffi::StatusLine {
    ffi::StatusLine {
        major: version.0,
        minor: version.1,
        kind: match s.kind {
            core::StatusKind::MissingStatus => ffi::StatusKind::MissingStatus,
            core::StatusKind::MissingCode => ffi::StatusKind::MissingCode,
            core::StatusKind::Code => ffi::StatusKind::Code,
        },
        response_code: s.response_code,
        code_begin: s.code.0,
        code_end: s.code.1,
        text_begin: s.text.0,
        text_end: s.text.1,
    }
}

unsafe fn parse_status_line(line: Bytes, has_headers: bool) -> ffi::StatusLine {
    // SAFETY: Guaranteed by the caller.
    let s = core::parse_status_line(unsafe { line.get() }, has_headers);
    status_line_from(s.version, s.status)
}

unsafe fn parse_status(status: Bytes) -> ffi::StatusLine {
    // SAFETY: Guaranteed by the caller.
    status_line_from((0, 0), core::parse_status(unsafe { status.get() }, 0))
}

/// Runs `index` with an emitter that stores entries into `out` while they
/// fit, and returns how many were emitted.
fn collect(out: &mut [ParsedHeader], index: impl FnOnce(&mut dyn FnMut(core::Entry))) -> usize {
    let mut n = 0;
    index(&mut |e: core::Entry| {
        if let Some(slot) = out.get_mut(n) {
            *slot = ParsedHeader {
                name_begin: e.name_begin,
                name_end: e.name_end,
                value_begin: e.value_begin,
                value_end: e.value_end,
            };
        }
        n += 1;
    });
    n
}

unsafe fn index_headers(raw: Bytes, start: usize, out: ParsedOut) -> usize {
    // SAFETY: Guaranteed by the caller.
    let (raw, out) = unsafe { (raw.get(), slice_mut(out.data, out.len)) };
    collect(out, |emit| core::index_headers(raw, start, &mut |e| emit(e)))
}

unsafe fn index_built_headers(
    raw: Bytes,
    start: usize,
    colons: *const u32,
    num_colons: usize,
    out: ParsedOut,
) -> usize {
    // SAFETY: Guaranteed by the caller.
    let (raw, colons, out) =
        unsafe { (raw.get(), slice(colons, num_colons), slice_mut(out.data, out.len)) };
    collect(out, |emit| core::index_built_headers(raw, start, colons, &mut |e| emit(e)))
}

unsafe fn find_header(headers: Headers, from: usize, name: Bytes) -> usize {
    // SAFETY: Guaranteed by the caller.
    unsafe { core::find_header(headers.raw(), headers.parsed(), from, name.get()) }
        .unwrap_or(usize::MAX)
}

unsafe fn has_header_value(headers: Headers, name: Bytes, value: Bytes) -> bool {
    // SAFETY: Guaranteed by the caller.
    unsafe { core::has_header_value(headers.raw(), headers.parsed(), name.get(), value.get()) }
}

unsafe fn normalized_header(headers: Headers, name: Bytes, out: Out) -> usize {
    // SAFETY: Guaranteed by the caller.
    unsafe { core::normalized_header(headers.raw(), headers.parsed(), name.get(), out.get()) }
        .unwrap_or(usize::MAX)
}

unsafe fn cache_control(headers: Headers) -> ffi::CacheControl {
    // SAFETY: Guaranteed by the caller.
    let cc = unsafe { core::cache_control(headers.raw(), headers.parsed()) };
    ffi::CacheControl {
        has_restriction: cc.has_restriction,
        immutable: cc.immutable,
        must_revalidate: cc.must_revalidate,
        max_age: cc.max_age.unwrap_or(-1),
        stale_while_revalidate: cc.stale_while_revalidate.unwrap_or(-1),
        pragma_no_cache: cc.pragma_no_cache,
    }
}

unsafe fn cache_control_seconds(headers: Headers, directive: Bytes) -> i64 {
    // SAFETY: Guaranteed by the caller.
    unsafe { core::cache_control_seconds(headers.raw(), headers.parsed(), directive.get()) }
        .unwrap_or(-1)
}

unsafe fn connection_keep_alive(headers: Headers) -> u8 {
    // SAFETY: Guaranteed by the caller.
    match unsafe { core::connection_keep_alive(headers.raw(), headers.parsed()) } {
        None => 0,
        Some(true) => 1,
        Some(false) => 2,
    }
}

unsafe fn parse_age(value: Bytes) -> i64 {
    // SAFETY: Guaranteed by the caller.
    core::parse_age(unsafe { value.get() }).map_or(-1, i64::from)
}

unsafe fn parse_non_negative_int64(value: Bytes) -> i64 {
    // SAFETY: Guaranteed by the caller.
    core::parse_non_negative_int64(unsafe { value.get() }).unwrap_or(-1)
}

unsafe fn is_cookie_response_header(name: Bytes) -> bool {
    // SAFETY: Guaranteed by the caller.
    core::is_cookie_response_header(unsafe { name.get() })
}

/// SAFETY: See the bridge; `headers.raw` must be writable.
unsafe fn remove_in_place(headers: Headers, set: &core::NameSet) -> usize {
    // SAFETY: Guaranteed by the caller. `parsed` and `raw` are separate C++
    // buffers, so the shared and mutable views do not overlap.
    let (raw, parsed) =
        unsafe { (slice_mut(headers.raw.cast_mut(), headers.raw_len), headers.parsed()) };
    core::remove_headers_in_place(raw, parsed, set)
}

unsafe fn remove_headers_in_place(headers: Headers, names_nul_terminated: Bytes) -> usize {
    let mut set = core::NameSet::new();
    // SAFETY: Guaranteed by the caller.
    if let Some((_, names)) = unsafe { names_nul_terminated.get() }.split_last() {
        names.split(|&c| c == 0).for_each(|n| set.insert(n));
    }
    set.finish();
    // SAFETY: Guaranteed by the caller.
    unsafe { remove_in_place(headers, &set) }
}

unsafe fn remove_header_in_place(headers: Headers, name: Bytes) -> usize {
    let mut set = core::NameSet::new();
    // SAFETY: Guaranteed by the caller.
    set.insert(unsafe { name.get() });
    set.finish();
    // SAFETY: Guaranteed by the caller.
    unsafe { remove_in_place(headers, &set) }
}

unsafe fn merge_update(old_headers: Headers, new_headers: Headers, out: Out) -> usize {
    // SAFETY: Guaranteed by the caller.
    unsafe {
        core::merge_update(
            old_headers.raw(),
            old_headers.parsed(),
            new_headers.raw(),
            new_headers.parsed(),
            out.get(),
        )
    }
}

unsafe fn remove_header_line(headers: Headers, name: Bytes, value: Bytes, out: Out) -> usize {
    // SAFETY: Guaranteed by the caller.
    unsafe {
        core::remove_header_line(
            headers.raw(),
            headers.parsed(),
            name.get(),
            value.get(),
            out.get(),
        )
    }
}

unsafe fn serialize(headers: Headers, options: i32, out: Out) -> usize {
    // SAFETY: Guaranteed by the caller.
    unsafe { core::serialize(headers.raw(), headers.parsed(), options, out.get()) }
}
