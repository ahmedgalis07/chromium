// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust implementation of
//! `base/strings/utf_string_conversions.h` and
//! `base/strings/utf_offset_string_conversions.h`.
//!
//! The logic lives in `utf_string_conversions_core.rs`. C++ owns all
//! allocation and passes Rust a buffer to fill: of the worst-case length for
//! conversions from and to UTF-8, which C++ then trims, and of the exact
//! length for conversions between UTF-16 and UTF-32. "utf32" is `wchar_t` where it is 32 bits wide.
//! An adjustment list is passed as a flat slice of `size_t` triples laid out
//! like `OffsetAdjuster::Adjustment`.

mod utf_string_conversions_core;

use utf_string_conversions_core as core_impl;

#[cxx::bridge(namespace = "base::internal")]
mod ffi {
    extern "Rust" {
        // UTF-8 input is decoded in one pass: `dst` must be at least
        // `src.len()` long. Returns the number of units written, and sets
        // `ok` to false if any input was replaced with U+FFFD.
        fn utf8_to_utf16(src: &[u8], dst: &mut [u16], ok: &mut bool) -> usize;
        fn utf8_to_utf32(src: &[u8], dst: &mut [u32], ok: &mut bool) -> usize;

        // Encoding to UTF-8 is also one pass: `dst` must be at least the
        // bound long. Returns the number of bytes written, and sets `ok` as
        // above.
        fn utf16_to_utf8_bound(src: &[u16]) -> usize;
        fn utf16_to_utf8(src: &[u16], dst: &mut [u8], ok: &mut bool) -> usize;
        fn utf32_to_utf8_bound(src: &[u32]) -> usize;
        fn utf32_to_utf8(src: &[u32], dst: &mut [u8], ok: &mut bool) -> usize;

        // For other input, each `*_len` returns the exact output length of
        // the matching converter, whose `dst` must be exactly that long, and
        // sets `fast`, which the caller passes back to the converter
        // unchanged. Converters return false if any input was replaced with
        // U+FFFD.
        fn utf16_to_utf32_len(src: &[u16], fast: &mut bool) -> usize;
        fn utf16_to_utf32(src: &[u16], fast: bool, dst: &mut [u32]) -> bool;
        fn utf32_to_utf16_len(src: &[u32], fast: &mut bool) -> usize;
        fn utf32_to_utf16(src: &[u32], fast: bool, dst: &mut [u16]) -> bool;

        // `adjustments` must hold exactly 3 * the adjustment count; `dst` and
        // the result are as for `utf8_to_utf16`.
        fn utf8_to_utf16_adjustment_count(src: &[u8]) -> usize;
        fn utf8_to_utf16_with_adjustments(
            src: &[u8],
            dst: &mut [u16],
            adjustments: &mut [usize],
            ok: &mut bool,
        ) -> usize;
        // Returns the output length and sets `adjustment_count`. The
        // converter's `adjustments` must hold exactly 3 * adjustment_count.
        fn utf16_to_utf8_len_with_adjustments(src: &[u16], adjustment_count: &mut usize) -> usize;
        fn utf16_to_utf8_with_adjustments(
            src: &[u16],
            dst: &mut [u8],
            adjustments: &mut [usize],
        ) -> bool;

        // OffsetAdjuster.
        fn adjust_offset(adjustments: &[usize], offset: usize, limit: usize) -> usize;
        fn adjust_offsets(adjustments: &[usize], offsets: &mut [usize], limit: usize);
        fn unadjust_offset(adjustments: &[usize], offset: usize) -> usize;
        fn unadjust_offsets(adjustments: &[usize], offsets: &mut [usize]);
        /// `out` must hold at least `first.len() + adjusted.len()` values.
        /// Returns the number of values written.
        fn merge_sequential_adjustments(
            first: &[usize],
            adjusted: &[usize],
            out: &mut [usize],
        ) -> usize;
    }
}

use core_impl::{
    adjust_offset, adjust_offsets, merge_sequential_adjustments, unadjust_offset, unadjust_offsets,
    utf16_to_utf32, utf16_to_utf32_len, utf16_to_utf8, utf16_to_utf8_bound,
    utf16_to_utf8_with_adjustments, utf32_to_utf16, utf32_to_utf16_len, utf32_to_utf8,
    utf32_to_utf8_bound, utf8_to_utf16, utf8_to_utf16_adjustment_count,
    utf8_to_utf16_with_adjustments, utf8_to_utf32,
};

fn utf16_to_utf8_len_with_adjustments(src: &[u16], adjustment_count: &mut usize) -> usize {
    let (len, count) = core_impl::utf16_to_utf8_len_with_adjustments(src);
    *adjustment_count = count;
    len
}
