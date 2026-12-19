// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust `Content-Disposition` parser in
//! `http_content_disposition_core.rs` to http_content_disposition.cc.
//!
//! Charset conversion and base64 stay in C++ (ICU and `base`), declared in
//! http_content_disposition_rust_host.h. They are only reached for non-ASCII
//! or encoded filenames, so the common case never leaves Rust.

chromium::import! {
    "//base:escape_core";
}

mod http_content_disposition_core;

use cxx::{let_cxx_string, CxxString};
use http_content_disposition_core as core;
use std::pin::Pin;

#[cxx::bridge(namespace = "net::content_disposition_internal")]
mod ffi {
    struct ParseResult {
        is_attachment: bool,
        /// A combination of `HttpContentDisposition::ParseResultFlags`.
        flags: i32,
    }

    unsafe extern "C++" {
        include!("net/http/http_content_disposition_rust_host.h");

        fn Base64Decode(input: &[u8], out: Pin<&mut CxxString>) -> bool;
        fn ConvertToUtf8(text: &[u8], charset: &[u8], out: Pin<&mut CxxString>) -> bool;
        fn ConvertToUtf8AndNormalize(text: &[u8], charset: &[u8], out: Pin<&mut CxxString>)
            -> bool;
        fn LegacyToUtf8(word: &[u8], referrer_charset: &[u8], out: Pin<&mut CxxString>);
    }

    extern "Rust" {
        /// Parses `header` and writes the filename into `filename`, which
        /// must be empty. With `first_value_only`, only the part before the
        /// first unquoted comma is parsed, for headers that may have been
        /// merged.
        fn parse_content_disposition(
            header: &[u8],
            referrer_charset: &[u8],
            first_value_only: bool,
            filename: Pin<&mut CxxString>,
        ) -> ParseResult;
    }
}

/// Calls a C++ function that writes into a `std::string` and appends what it
/// wrote to `out`.
fn via_cxx_string(out: &mut Vec<u8>, f: impl FnOnce(Pin<&mut CxxString>) -> bool) -> bool {
    let_cxx_string!(s = "");
    let ok = f(s.as_mut());
    out.extend_from_slice(s.as_bytes());
    ok
}

struct CxxHost;

impl core::Host for CxxHost {
    fn base64_decode(&self, input: &[u8], out: &mut Vec<u8>) -> bool {
        via_cxx_string(out, |s| ffi::Base64Decode(input, s))
    }
    fn convert_to_utf8(&self, text: &[u8], charset: &[u8], out: &mut Vec<u8>) -> bool {
        via_cxx_string(out, |s| ffi::ConvertToUtf8(text, charset, s))
    }
    fn convert_to_utf8_and_normalize(
        &self,
        text: &[u8],
        charset: &[u8],
        out: &mut Vec<u8>,
    ) -> bool {
        via_cxx_string(out, |s| ffi::ConvertToUtf8AndNormalize(text, charset, s))
    }
    fn legacy_to_utf8(&self, word: &[u8], referrer_charset: &[u8], out: &mut Vec<u8>) {
        via_cxx_string(out, |s| {
            ffi::LegacyToUtf8(word, referrer_charset, s);
            true
        });
    }
}

fn parse_content_disposition(
    header: &[u8],
    referrer_charset: &[u8],
    first_value_only: bool,
    filename: Pin<&mut CxxString>,
) -> ffi::ParseResult {
    let header = if first_value_only { core::first_value(header) } else { header };
    let r = core::parse(header, referrer_charset, &CxxHost);
    filename.push_bytes(&r.filename);
    ffi::ParseResult { is_attachment: r.is_attachment, flags: r.parse_result_flags }
}
