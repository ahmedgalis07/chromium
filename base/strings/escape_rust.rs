// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust implementation of `base/strings/escape.h`.
//!
//! The logic lives in `escape_core.rs`. This file only maps C++-friendly
//! types onto it. See escape.cc for the C++ side, which owns all allocation:
//! it sizes each output buffer once and Rust fills it in place.

chromium::import! {
    "//base:escape_core";
}

use escape_core::{rule, Charmap};

#[cxx::bridge(namespace = "base::internal")]
mod ffi {
    /// Which set of characters to percent-escape. Each value corresponds to
    /// one public `base::Escape*()` function.
    #[repr(u8)]
    enum EscapeCharset {
        Unreserved,
        Query,
        Path,
        NSURL,
        UrlEncoded,
        NonASCIIAndPercent,
        NonASCII,
        ExternalHandler,
    }

    /// Mirrors `base::OffsetAdjuster::Adjustment`.
    struct UnescapeAdjustment {
        original_offset: usize,
        original_length: usize,
        output_length: usize,
    }

    extern "Rust" {
        /// Exact output size of `escape_into`.
        fn escaped_len(text: &[u8], charset: EscapeCharset, use_plus: bool) -> usize;
        /// Percent-escapes `text` into `out`, which must be `escaped_len()`
        /// bytes long. Returns the number of bytes written.
        fn escape_into(
            text: &[u8],
            charset: EscapeCharset,
            use_plus: bool,
            out: &mut [u8],
        ) -> usize;

        fn escaped_for_html_len(text: &[u8]) -> usize;
        fn escape_for_html_into(text: &[u8], out: &mut [u8]) -> usize;
        fn escaped_for_html_len16(text: &[u16]) -> usize;
        fn escape_for_html_into16(text: &[u16], out: &mut [u16]) -> usize;
        /// `out` must be at least `text.len()` long.
        fn unescape_for_html_into16(text: &[u16], out: &mut [u16]) -> usize;

        /// `out` must be at least `text.len()` long. `rules` must not be NONE.
        fn unescape_url_into(text: &[u8], rules: u32, out: &mut [u8]) -> usize;
        /// As above, and appends offset adjustments to `adjustments`.
        fn unescape_url_with_adjustments_into(
            text: &[u8],
            rules: u32,
            out: &mut [u8],
            adjustments: &mut Vec<UnescapeAdjustment>,
        ) -> usize;
        /// `out` must be at least `text.len()` long.
        fn unescape_binary_into(text: &[u8], rules: u32, out: &mut [u8]) -> usize;

        fn contains_encoded_bytes(text: &[u8], bytes: &[u8]) -> bool;
    }
}

use ffi::{EscapeCharset, UnescapeAdjustment};

/// Returns the charmap for `charset` and whether valid `%XX` sequences in the
/// input are kept as is rather than having their `%` escaped.
fn charmap_for(charset: EscapeCharset) -> (&'static Charmap, bool) {
    match charset {
        EscapeCharset::Unreserved => (&escape_core::UNRESERVED, false),
        EscapeCharset::Query => (&escape_core::QUERY, false),
        EscapeCharset::Path => (&escape_core::PATH, false),
        EscapeCharset::NSURL => (&escape_core::NSURL, true),
        EscapeCharset::UrlEncoded => (&escape_core::URL_ENCODED, false),
        EscapeCharset::NonASCIIAndPercent => (&escape_core::NON_ASCII_AND_PERCENT, false),
        EscapeCharset::NonASCII => (&escape_core::NON_ASCII, false),
        EscapeCharset::ExternalHandler => (&escape_core::EXTERNAL_HANDLER, true),
        _ => unreachable!("invalid EscapeCharset"),
    }
}

fn escaped_len(text: &[u8], charset: EscapeCharset, use_plus: bool) -> usize {
    let (map, keep) = charmap_for(charset);
    escape_core::escaped_len(text, map, use_plus, keep)
}

fn escape_into(text: &[u8], charset: EscapeCharset, use_plus: bool, out: &mut [u8]) -> usize {
    let (map, keep) = charmap_for(charset);
    escape_core::escape_into(text, map, use_plus, keep, out)
}

fn escaped_for_html_len(text: &[u8]) -> usize {
    escape_core::escaped_for_html_len(text)
}

fn escape_for_html_into(text: &[u8], out: &mut [u8]) -> usize {
    escape_core::escape_for_html_into(text, out)
}

fn escaped_for_html_len16(text: &[u16]) -> usize {
    escape_core::escaped_for_html_len(text)
}

fn escape_for_html_into16(text: &[u16], out: &mut [u16]) -> usize {
    escape_core::escape_for_html_into(text, out)
}

fn unescape_for_html_into16(text: &[u16], out: &mut [u16]) -> usize {
    escape_core::unescape_for_html_into(text, out)
}

fn unescape_url_into(text: &[u8], rules: u32, out: &mut [u8]) -> usize {
    debug_assert_ne!(rules, rule::NONE);
    escape_core::unescape_url_into(text, rules, out, |_| {})
}

fn unescape_url_with_adjustments_into(
    text: &[u8],
    rules: u32,
    out: &mut [u8],
    adjustments: &mut Vec<UnescapeAdjustment>,
) -> usize {
    debug_assert_ne!(rules, rule::NONE);
    escape_core::unescape_url_into(text, rules, out, |offset| {
        adjustments.push(UnescapeAdjustment {
            original_offset: offset,
            original_length: 3,
            output_length: 1,
        })
    })
}

fn unescape_binary_into(text: &[u8], rules: u32, out: &mut [u8]) -> usize {
    escape_core::unescape_binary_into(text, rules, out)
}

fn contains_encoded_bytes(text: &[u8], bytes: &[u8]) -> bool {
    escape_core::contains_encoded_bytes(text, bytes)
}
