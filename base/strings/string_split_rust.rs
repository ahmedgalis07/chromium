// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust implementation of
//! `base/strings/string_split.h`.
//!
//! The logic lives in `string_split_core.rs`. This file only maps
//! C++-friendly types onto it. Pieces come back as `start, end` offset pairs
//! written into a buffer the C++ side owns (normally on its stack), so no
//! allocation crosses the boundary. See string_split.cc.

mod string_split_core;

use string_split_core::{SplitOptions, DONE};

#[cxx::bridge(namespace = "base::internal::rust_split")]
mod ffi {
    extern "Rust" {
        /// Splits at any unit of `separators`. Writes up to `out.len() / 2`
        /// `start, end` pairs and returns how many. `cursor` starts at 0 and
        /// is `usize::MAX` when there is nothing left.
        fn split_any8(
            input: &[u8],
            separators: &[u8],
            trim: bool,
            nonempty: bool,
            cursor: &mut usize,
            out: &mut [usize],
        ) -> usize;
        fn split_any16(
            input: &[u16],
            separators: &[u16],
            trim: bool,
            nonempty: bool,
            cursor: &mut usize,
            out: &mut [usize],
        ) -> usize;

        /// Splits at each occurrence of `delimiter`. Same contract as
        /// `split_any8`.
        fn split_substr8(
            input: &[u8],
            delimiter: &[u8],
            trim: bool,
            nonempty: bool,
            cursor: &mut usize,
            out: &mut [usize],
        ) -> usize;
        fn split_substr16(
            input: &[u16],
            delimiter: &[u16],
            trim: bool,
            nonempty: bool,
            cursor: &mut usize,
            out: &mut [usize],
        ) -> usize;

        /// Writes up to `out.len() / 4` `key_start, key_end, value_start,
        /// value_end` tuples. Clears `ok` on a pair with no key or value.
        fn split_key_value_pairs(
            input: &[u8],
            kv_delimiter: u8,
            pair_delimiter: &[u8],
            cursor: &mut usize,
            ok: &mut bool,
            out: &mut [usize],
        ) -> usize;

        /// Index of the first / last byte of `input` in `separators`, or
        /// `usize::MAX`.
        fn find_first_of(input: &[u8], separators: &[u8]) -> usize;
        fn find_last_of(input: &[u8], separators: &[u8]) -> usize;
    }
}

fn opts(trim: bool, nonempty: bool) -> SplitOptions {
    SplitOptions { trim, nonempty }
}

fn split_any8(
    input: &[u8],
    separators: &[u8],
    trim: bool,
    nonempty: bool,
    cursor: &mut usize,
    out: &mut [usize],
) -> usize {
    string_split_core::split_any(input, separators, opts(trim, nonempty), cursor, out)
}

fn split_any16(
    input: &[u16],
    separators: &[u16],
    trim: bool,
    nonempty: bool,
    cursor: &mut usize,
    out: &mut [usize],
) -> usize {
    string_split_core::split_any(input, separators, opts(trim, nonempty), cursor, out)
}

fn split_substr8(
    input: &[u8],
    delimiter: &[u8],
    trim: bool,
    nonempty: bool,
    cursor: &mut usize,
    out: &mut [usize],
) -> usize {
    string_split_core::split_substr(input, delimiter, opts(trim, nonempty), cursor, out)
}

fn split_substr16(
    input: &[u16],
    delimiter: &[u16],
    trim: bool,
    nonempty: bool,
    cursor: &mut usize,
    out: &mut [usize],
) -> usize {
    string_split_core::split_substr(input, delimiter, opts(trim, nonempty), cursor, out)
}

fn split_key_value_pairs(
    input: &[u8],
    kv_delimiter: u8,
    pair_delimiter: &[u8],
    cursor: &mut usize,
    ok: &mut bool,
    out: &mut [usize],
) -> usize {
    string_split_core::split_key_value_pairs(input, kv_delimiter, pair_delimiter, cursor, ok, out)
}

fn find_first_of(input: &[u8], separators: &[u8]) -> usize {
    string_split_core::find_first_of(input, separators).unwrap_or(DONE)
}

fn find_last_of(input: &[u8], separators: &[u8]) -> usize {
    string_split_core::find_last_of(input, separators).unwrap_or(DONE)
}
