// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust HTTP string utilities behind
//! `net/http/http_util.h`.
//!
//! The logic lives in `http_util_core.rs`. This file only maps C++-friendly
//! types onto it. Inputs are byte slices, results are byte offsets into them
//! or bytes written into a buffer that C++ sized, and the few outputs whose
//! size is not known up front are appended to a `std::string` after one
//! exact `reserve()`.

mod http_util_core;

use core::pin::Pin;
use cxx::CxxString;
use http_util_core as core_impl;

/// Returned for "not found" / "invalid", mapped to `std::string::npos`.
const NPOS: usize = usize::MAX;

#[cxx::bridge(namespace = "net::http_util_rust")]
mod ffi {
    /// The state of a `HttpUtil::ValuesIterator` (or of the values iterator
    /// inside a `NameValuePairsIterator`).
    struct ValuesState {
        pos: usize,
        is_delim: bool,
        value_begin: usize,
        value_end: usize,
    }

    /// The state of a `HttpUtil::HeadersIterator`.
    struct HeadersState {
        pos: usize,
        name_begin: usize,
        name_end: usize,
        values_begin: usize,
        values_end: usize,
    }

    #[repr(u8)]
    enum PairStatus {
        End,
        Invalid,
        Valid,
    }

    /// One step of a `NameValuePairsIterator`; offsets into its input.
    struct NameValuePair {
        status: PairStatus,
        name_begin: usize,
        name_end: usize,
        value_begin: usize,
        value_end: usize,
        /// The value is a quoted-string; unquote it with `unquote`.
        quoted: bool,
    }

    /// The fields of a `net::HttpByteRange`.
    struct ByteRange {
        first: i64,
        last: i64,
        suffix: i64,
    }

    struct RangeHeaderResult {
        /// How many ranges to append. Only the first `ranges.len()` are
        /// written; if this is larger, parse again with a larger buffer.
        count: usize,
        ok: bool,
    }

    #[repr(u8)]
    enum FetchRangeKind {
        Invalid,
        Suffix,
        RightUnbounded,
        Bounded,
    }

    struct FetchRange {
        kind: FetchRangeKind,
        a: i64,
        b: i64,
    }

    struct ContentRange {
        ok: bool,
        first: i64,
        last: i64,
        length: i64,
    }

    /// An encoding's offsets in the header value.
    struct Span {
        begin: usize,
        end: usize,
    }

    #[repr(u8)]
    enum EncodingsStatus {
        RejectedUntouched,
        Failed,
        Ok,
    }

    struct EncodingsResult {
        status: EncodingsStatus,
        /// As in `RangeHeaderResult`.
        count: usize,
    }

    extern "Rust" {
        fn is_token_char(c: u8) -> bool;
        fn is_token(s: &[u8]) -> bool;
        fn is_parm_name(s: &[u8]) -> bool;
        fn is_valid_header_value(s: &[u8]) -> bool;
        fn is_method_safe(method: &[u8]) -> bool;
        fn is_method_idempotent(method: &[u8]) -> bool;
        fn is_safe_header(name: &[u8], value: &[u8]) -> bool;
        fn is_non_coalescing_header(name: &[u8]) -> bool;

        /// Moves `begin` and `end` (offsets into `s`) inward past LWS.
        fn trim_lws(s: &[u8], begin: &mut usize, end: &mut usize);

        /// Unquotes `s` into `out` (at least `s.len()` bytes). Returns the
        /// length written, or `usize::MAX` if `s` is not a (strictly, with
        /// `strict`) valid quoted-string.
        fn unquote(s: &[u8], strict: bool, out: &mut [u8]) -> usize;
        fn quoted_len(s: &[u8]) -> usize;
        /// `out` must be exactly `quoted_len(s)` bytes.
        fn quote(s: &[u8], out: &mut [u8]);

        /// These return `usize::MAX` for "not found".
        fn locate_start_of_status_line(buf: &[u8]) -> usize;
        fn locate_end_of_headers(buf: &[u8], i: usize, accept_empty_header_list: bool) -> usize;
        /// `out` must be at least `input.len() + 2` bytes. Returns the length
        /// written.
        fn assemble_raw_headers(input: &[u8], out: &mut [u8]) -> usize;
        fn convert_headers_back_to_http_response(s: &[u8], out: Pin<&mut CxxString>);

        fn values_next(s: &[u8], delimiter: u8, ignore_empty: bool, state: &mut ValuesState) -> bool;
        fn headers_next(s: &[u8], delimiters: &[u8], state: &mut HeadersState) -> bool;
        fn name_value_pairs_next(
            s: &[u8],
            delimiter: u8,
            values_optional: bool,
            strict_quotes: bool,
            state: &mut ValuesState,
        ) -> NameValuePair;

        fn parse_range_header(s: &[u8], ranges: &mut [ByteRange]) -> RangeHeaderResult;
        fn parse_fetch_single_range(s: &[u8], allow_whitespace: bool) -> FetchRange;
        fn parse_content_range_for_206(s: &[u8]) -> ContentRange;

        fn parse_accept_encoding(s: &[u8], encodings: &mut [Span]) -> EncodingsResult;
        fn parse_content_encoding(s: &[u8], encodings: &mut [Span]) -> EncodingsResult;

        fn expand_language_list(prefs: &[u8], out: Pin<&mut CxxString>);
        fn generate_accept_language_header(list: &[u8], out: Pin<&mut CxxString>);
    }
}

/// Appends to a `std::string`.
struct CxxSink<'a>(Pin<&'a mut CxxString>);

impl core_impl::Sink for CxxSink<'_> {
    fn reserve(&mut self, additional: usize) {
        self.0.as_mut().reserve(additional);
    }
    fn push(&mut self, bytes: &[u8]) {
        self.0.as_mut().push_bytes(bytes);
    }
}

fn is_token_char(c: u8) -> bool {
    core_impl::is_token_char(c)
}
fn is_token(s: &[u8]) -> bool {
    core_impl::is_token(s)
}
fn is_parm_name(s: &[u8]) -> bool {
    core_impl::is_parm_name(s)
}
fn is_valid_header_value(s: &[u8]) -> bool {
    core_impl::is_valid_header_value(s)
}
fn is_method_safe(method: &[u8]) -> bool {
    core_impl::is_method_safe(method)
}
fn is_method_idempotent(method: &[u8]) -> bool {
    core_impl::is_method_idempotent(method)
}
fn is_safe_header(name: &[u8], value: &[u8]) -> bool {
    core_impl::is_safe_header(name, value)
}
fn is_non_coalescing_header(name: &[u8]) -> bool {
    core_impl::is_non_coalescing_header(name)
}

fn trim_lws(s: &[u8], begin: &mut usize, end: &mut usize) {
    (*begin, *end) = core_impl::trim_lws_range(s, *begin, *end);
}

fn unquote(s: &[u8], strict: bool, out: &mut [u8]) -> usize {
    core_impl::unquote(s, strict, out).unwrap_or(NPOS)
}
fn quoted_len(s: &[u8]) -> usize {
    core_impl::quoted_len(s)
}
fn quote(s: &[u8], out: &mut [u8]) {
    core_impl::quote(s, out)
}

fn locate_start_of_status_line(buf: &[u8]) -> usize {
    core_impl::locate_start_of_status_line(buf).unwrap_or(NPOS)
}
fn locate_end_of_headers(buf: &[u8], i: usize, accept_empty_header_list: bool) -> usize {
    core_impl::locate_end_of_headers(buf, i, accept_empty_header_list).unwrap_or(NPOS)
}
fn assemble_raw_headers(input: &[u8], out: &mut [u8]) -> usize {
    core_impl::assemble_raw_headers(input, out)
}
fn convert_headers_back_to_http_response(s: &[u8], out: Pin<&mut CxxString>) {
    core_impl::convert_headers_back_to_http_response(s, &mut CxxSink(out))
}

fn to_core(s: &ffi::ValuesState) -> core_impl::ValuesState {
    core_impl::ValuesState {
        pos: s.pos,
        is_delim: s.is_delim,
        value_begin: s.value_begin,
        value_end: s.value_end,
    }
}
fn from_core(c: core_impl::ValuesState, s: &mut ffi::ValuesState) {
    s.pos = c.pos;
    s.is_delim = c.is_delim;
    s.value_begin = c.value_begin;
    s.value_end = c.value_end;
}

fn values_next(s: &[u8], delimiter: u8, ignore_empty: bool, state: &mut ffi::ValuesState) -> bool {
    let mut st = to_core(state);
    let found = core_impl::values_next(s, delimiter, ignore_empty, &mut st);
    from_core(st, state);
    found
}

fn headers_next(s: &[u8], delimiters: &[u8], state: &mut ffi::HeadersState) -> bool {
    let mut st = core_impl::HeadersState {
        pos: state.pos,
        name_begin: state.name_begin,
        name_end: state.name_end,
        values_begin: state.values_begin,
        values_end: state.values_end,
    };
    let found = core_impl::headers_next(s, delimiters, &mut st);
    state.pos = st.pos;
    state.name_begin = st.name_begin;
    state.name_end = st.name_end;
    state.values_begin = st.values_begin;
    state.values_end = st.values_end;
    found
}

fn name_value_pairs_next(
    s: &[u8],
    delimiter: u8,
    values_optional: bool,
    strict_quotes: bool,
    state: &mut ffi::ValuesState,
) -> ffi::NameValuePair {
    let mut st = to_core(state);
    let pair = core_impl::name_value_pairs_next(s, delimiter, values_optional, strict_quotes, &mut st);
    from_core(st, state);
    match pair {
        None => ffi::NameValuePair {
            status: ffi::PairStatus::End,
            name_begin: 0,
            name_end: 0,
            value_begin: 0,
            value_end: 0,
            quoted: false,
        },
        Some(p) => ffi::NameValuePair {
            status: if p.valid { ffi::PairStatus::Valid } else { ffi::PairStatus::Invalid },
            name_begin: p.name_begin,
            name_end: p.name_end,
            value_begin: p.value_begin,
            value_end: p.value_end,
            quoted: p.quoted,
        },
    }
}

fn parse_range_header(s: &[u8], ranges: &mut [ffi::ByteRange]) -> ffi::RangeHeaderResult {
    let mut count = 0;
    let ok = core_impl::parse_range_header(s, |r| {
        if let Some(dst) = ranges.get_mut(count) {
            *dst = ffi::ByteRange { first: r.first, last: r.last, suffix: r.suffix };
        }
        count += 1;
    });
    ffi::RangeHeaderResult { count, ok }
}

fn parse_fetch_single_range(s: &[u8], allow_whitespace: bool) -> ffi::FetchRange {
    use core_impl::FetchRange as F;
    use ffi::FetchRangeKind as K;
    let (kind, a, b) = match core_impl::parse_fetch_single_range(s, allow_whitespace) {
        F::Invalid => (K::Invalid, 0, 0),
        F::Suffix(n) => (K::Suffix, n, 0),
        F::RightUnbounded(n) => (K::RightUnbounded, n, 0),
        F::Bounded(x, y) => (K::Bounded, x, y),
    };
    ffi::FetchRange { kind, a, b }
}

fn parse_content_range_for_206(s: &[u8]) -> ffi::ContentRange {
    match core_impl::parse_content_range_for_206(s) {
        Some((first, last, length)) => ffi::ContentRange { ok: true, first, last, length },
        None => ffi::ContentRange { ok: false, first: -1, last: -1, length: -1 },
    }
}

/// Runs an encodings parser, writing what it emits to `out` (up to its
/// length) and counting it.
fn collect_encodings(
    out: &mut [ffi::Span],
    parse: impl FnOnce(&mut dyn FnMut(usize, usize)) -> core_impl::EncodingsStatus,
) -> ffi::EncodingsResult {
    let mut count = 0;
    let status = parse(&mut |begin, end| {
        if let Some(dst) = out.get_mut(count) {
            *dst = ffi::Span { begin, end };
        }
        count += 1;
    });
    let status = match status {
        core_impl::EncodingsStatus::RejectedUntouched => ffi::EncodingsStatus::RejectedUntouched,
        core_impl::EncodingsStatus::Failed => ffi::EncodingsStatus::Failed,
        core_impl::EncodingsStatus::Ok => ffi::EncodingsStatus::Ok,
    };
    ffi::EncodingsResult { status, count }
}

fn parse_accept_encoding(s: &[u8], encodings: &mut [ffi::Span]) -> ffi::EncodingsResult {
    collect_encodings(encodings, |emit| core_impl::parse_accept_encoding(s, emit))
}
fn parse_content_encoding(s: &[u8], encodings: &mut [ffi::Span]) -> ffi::EncodingsResult {
    collect_encodings(encodings, |emit| core_impl::parse_content_encoding(s, emit))
}

fn expand_language_list(prefs: &[u8], out: Pin<&mut CxxString>) {
    core_impl::expand_language_list(prefs, &mut CxxSink(out))
}
fn generate_accept_language_header(list: &[u8], out: Pin<&mut CxxString>) {
    core_impl::generate_accept_language_header(list, &mut CxxSink(out))
}
