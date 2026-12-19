// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust `data:` URL parser to `net::DataURL`.
//!
//! The logic lives in `data_url_core.rs`. This file only maps it onto
//! C++-friendly types. The C++ side owns all allocation: Rust appends the
//! MIME type and charset straight into the caller's `std::string`s, and
//! decodes the body in place in the caller's copy of it.

mod data_url_core;

use cxx::CxxString;
use std::pin::Pin;

#[cxx::bridge(namespace = "net::internal")]
mod ffi {
    struct DataUrlMetadata {
        /// False if the URL is not a valid data URL. Then nothing was written.
        ok: bool,
        /// Whether the body is base64, to be decoded by the caller.
        base64: bool,
        /// Offset of the undecoded body in `content`.
        body_offset: usize,
        /// Whether to remove ASCII whitespace from the (non-base64) body
        /// before decoding it.
        strip_whitespace: bool,
    }

    extern "Rust" {
        /// Parses the header of a data URL, given the URL's content (after
        /// `data:`, without the fragment). On success, appends the MIME type
        /// and charset to `mime_type` and `charset`, which should be empty.
        /// `remove_whitespace_switch` is whether the enterprise switch
        /// that strips whitespace from non-text bodies is on.
        fn parse_data_url_metadata(
            content: &[u8],
            preserve_parameters: bool,
            remove_whitespace_switch: bool,
            mime_type: Pin<&mut CxxString>,
            charset: Pin<&mut CxxString>,
        ) -> DataUrlMetadata;

        /// Decodes a non-base64 body in place: `body` holds a copy of it on
        /// entry, and its first N bytes the decoded body on return, where N
        /// is the return value.
        fn unescape_data_url_body_in_place(body: &mut [u8], strip_whitespace: bool) -> usize;
    }
}

use ffi::DataUrlMetadata;

fn parse_data_url_metadata(
    content: &[u8],
    preserve_parameters: bool,
    remove_whitespace_switch: bool,
    mut mime_type: Pin<&mut CxxString>,
    mut charset: Pin<&mut CxxString>,
) -> DataUrlMetadata {
    let Some(meta) = data_url_core::parse(content, preserve_parameters) else {
        return DataUrlMetadata {
            ok: false,
            base64: false,
            body_offset: 0,
            strip_whitespace: false,
        };
    };
    mime_type.as_mut().reserve(meta.mime_type_len());
    meta.write_mime_type(|piece| mime_type.as_mut().push_bytes(piece));
    charset.as_mut().push_bytes(meta.charset.as_bytes());
    DataUrlMetadata {
        ok: true,
        base64: meta.base64,
        body_offset: content.len() - meta.body.len(),
        strip_whitespace: remove_whitespace_switch && !meta.base64 && meta.strips_whitespace(),
    }
}

fn unescape_data_url_body_in_place(body: &mut [u8], strip_whitespace: bool) -> usize {
    data_url_core::unescape_body_in_place(body, strip_whitespace)
}
