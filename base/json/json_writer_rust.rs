// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust implementation of `base/json/string_escape.h`
//! and the formatting half of `base/json/json_writer.h`.
//!
//! The logic lives in `string_escape_core.rs` and `json_writer_core.rs`. This
//! file only adapts C++ types. Every function appends to a caller-owned
//! `std::string`; output is staged in a small stack buffer so that each call
//! makes as few appends to the `std::string` as possible.

mod json_writer_core;
mod string_escape_core;

use cxx::CxxString;
use std::pin::Pin;
use string_escape_core::Sink;

#[cxx::bridge(namespace = "base::internal")]
mod ffi {
    extern "Rust" {
        /// See `base::EscapeJSONString()`.
        fn escape_json_string(input: &[u8], put_in_quotes: bool, dest: Pin<&mut CxxString>)
            -> bool;
        fn escape_json_string16(
            input: &[u16],
            put_in_quotes: bool,
            dest: Pin<&mut CxxString>,
        ) -> bool;
        /// See `base::EscapeBytesAsInvalidJSONString()`.
        fn escape_bytes_as_invalid_json(
            input: &[u8],
            put_in_quotes: bool,
            dest: Pin<&mut CxxString>,
        );

        fn json_write_int(value: i32, dest: Pin<&mut CxxString>);
        fn json_write_double(value: f64, omit_type_preservation: bool, dest: Pin<&mut CxxString>);
        fn json_begin_dict(pretty: bool, dest: Pin<&mut CxxString>);
        fn json_dict_key(
            key: &[u8],
            first: bool,
            pretty: bool,
            indent_depth: usize,
            dest: Pin<&mut CxxString>,
        );
        fn json_end_dict(
            any_entries: bool,
            pretty: bool,
            indent_depth: usize,
            dest: Pin<&mut CxxString>,
        );
        fn json_begin_list(pretty: bool, dest: Pin<&mut CxxString>);
        fn json_list_separator(pretty: bool, dest: Pin<&mut CxxString>);
        fn json_end_list(pretty: bool, dest: Pin<&mut CxxString>);
        fn json_line_ending(dest: Pin<&mut CxxString>);
    }
}

/// A [`Sink`] that appends to a C++ `std::string`. Small pieces are gathered
/// in a stack buffer; pieces larger than the buffer go straight through.
struct CxxSink<'a> {
    dest: Pin<&'a mut CxxString>,
    buf: [u8; 256],
    len: usize,
}

impl<'a> CxxSink<'a> {
    fn new(dest: Pin<&'a mut CxxString>) -> Self {
        CxxSink { dest, buf: [0; 256], len: 0 }
    }

    fn flush(&mut self) {
        if self.len > 0 {
            self.dest.as_mut().push_bytes(&self.buf[..self.len]);
            self.len = 0;
        }
    }
}

impl Sink for CxxSink<'_> {
    #[inline]
    fn push(&mut self, bytes: &[u8]) {
        if self.len + bytes.len() > self.buf.len() {
            self.flush();
            if bytes.len() > self.buf.len() {
                self.dest.as_mut().push_bytes(bytes);
                return;
            }
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }
}

impl Drop for CxxSink<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// A [`Sink`] that appends each piece straight to a C++ `std::string`, for
/// calls that make only one or two appends.
struct Direct<'a>(Pin<&'a mut CxxString>);

impl Sink for Direct<'_> {
    #[inline]
    fn push(&mut self, bytes: &[u8]) {
        self.0.as_mut().push_bytes(bytes);
    }
}

fn escape_json_string(input: &[u8], put_in_quotes: bool, dest: Pin<&mut CxxString>) -> bool {
    string_escape_core::escape_json_utf8(input, put_in_quotes, &mut CxxSink::new(dest))
}

fn escape_json_string16(input: &[u16], put_in_quotes: bool, dest: Pin<&mut CxxString>) -> bool {
    string_escape_core::escape_json_utf16(input, put_in_quotes, &mut CxxSink::new(dest))
}

fn escape_bytes_as_invalid_json(input: &[u8], put_in_quotes: bool, dest: Pin<&mut CxxString>) {
    string_escape_core::escape_bytes_as_invalid_json(input, put_in_quotes, &mut CxxSink::new(dest))
}

fn json_write_int(value: i32, dest: Pin<&mut CxxString>) {
    json_writer_core::write_i64(value.into(), &mut Direct(dest))
}

fn json_write_double(value: f64, omit_type_preservation: bool, dest: Pin<&mut CxxString>) {
    json_writer_core::write_double(value, omit_type_preservation, &mut Direct(dest))
}

fn json_begin_dict(pretty: bool, dest: Pin<&mut CxxString>) {
    json_writer_core::begin_dict(pretty, &mut CxxSink::new(dest))
}

fn json_dict_key(
    key: &[u8],
    first: bool,
    pretty: bool,
    indent_depth: usize,
    dest: Pin<&mut CxxString>,
) {
    json_writer_core::dict_key(key, first, pretty, indent_depth, &mut CxxSink::new(dest))
}

fn json_end_dict(any_entries: bool, pretty: bool, indent_depth: usize, dest: Pin<&mut CxxString>) {
    json_writer_core::end_dict(any_entries, pretty, indent_depth, &mut CxxSink::new(dest))
}

fn json_begin_list(pretty: bool, dest: Pin<&mut CxxString>) {
    json_writer_core::begin_list(pretty, &mut Direct(dest))
}

fn json_list_separator(pretty: bool, dest: Pin<&mut CxxString>) {
    json_writer_core::list_separator(pretty, &mut Direct(dest))
}

fn json_end_list(pretty: bool, dest: Pin<&mut CxxString>) {
    json_writer_core::end_list(pretty, &mut Direct(dest))
}

fn json_line_ending(dest: Pin<&mut CxxString>) {
    dest.push_bytes(json_writer_core::LINE_ENDING);
}
