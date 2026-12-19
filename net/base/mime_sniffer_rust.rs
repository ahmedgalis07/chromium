// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust implementation of `net/base/mime_sniffer.h`.
//!
//! The logic lives in `mime_sniffer_core.rs`. Every MIME type it returns is a
//! `&'static str`, so nothing is allocated on the Rust side and the C++ side
//! (mime_sniffer.cc) assigns its output string once.

mod mime_sniffer_core;

#[cxx::bridge(namespace = "net::mime_sniffer_rust")]
mod ffi {
    struct SniffResult {
        /// The sniffed MIME type, or empty to keep the type hint. No sniffed
        /// type is ever empty.
        mime_type: &'static str,
        /// False if more content could change `mime_type`.
        have_enough_content: bool,
    }

    extern "Rust" {
        /// `url_is_file` and `url_path` are `url.SchemeIsFile()` and
        /// `url.path()`.
        fn sniff_mime_type(
            content: &[u8],
            url_is_file: bool,
            url_path: &[u8],
            type_hint: &[u8],
            force_sniff_file_url_for_html: bool,
        ) -> SniffResult;

        /// Empty if nothing matched.
        fn sniff_mime_type_from_local_data(content: &[u8]) -> &'static str;

        fn looks_like_binary(content: &[u8]) -> bool;

        /// The MIME-type-only part of `net::ShouldSniffMimeType`.
        fn is_sniffable_mime_type(mime_type: &[u8]) -> bool;
    }
}

fn sniff_mime_type(
    content: &[u8],
    url_is_file: bool,
    url_path: &[u8],
    type_hint: &[u8],
    force_sniff_file_url_for_html: bool,
) -> ffi::SniffResult {
    let r = mime_sniffer_core::sniff_mime_type(
        content,
        url_is_file,
        url_path,
        type_hint,
        force_sniff_file_url_for_html,
    );
    ffi::SniffResult {
        mime_type: r.mime_type.unwrap_or(""),
        have_enough_content: r.have_enough_content,
    }
}

fn sniff_mime_type_from_local_data(content: &[u8]) -> &'static str {
    mime_sniffer_core::sniff_mime_type_from_local_data(content).unwrap_or("")
}

use mime_sniffer_core::{is_sniffable_mime_type, looks_like_binary};
