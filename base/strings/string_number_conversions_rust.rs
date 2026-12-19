// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust implementation of
//! `base/strings/string_number_conversions.h`.
//!
//! The logic lives in `string_number_conversions_core.rs`. This file only maps
//! C++-friendly types onto it. C++ owns all allocation: number formatting
//! writes into a stack buffer the caller provides, and decoding writes into
//! storage the caller has already sized.

mod string_number_conversions_core;

use string_number_conversions_core as core_impl;

#[cxx::bridge(namespace = "base::internal")]
mod ffi {
    extern "Rust" {
        /// Writes `value` in decimal to the end of `out`, which must be at
        /// least 21 bytes long. Returns the index of the first byte written.
        fn format_i64(value: i64, out: &mut [u8]) -> usize;
        fn format_u64(value: u64, out: &mut [u8]) -> usize;

        /// Shortest round-trip form. `out` must be at least 32 bytes long.
        /// Writes nothing for infinities and NaN.
        fn format_double_shortest(value: f64, out: &mut [u8]) -> usize;
        /// Exactly `digits` digits after the point. `out` must be at least 162
        /// bytes long. Writes nothing for infinities, NaN, |value| >= 1e60 or
        /// `digits` > 100.
        fn format_double_fixed(value: f64, digits: i32, out: &mut [u8]) -> usize;

        // Decimal string -> integer. Each sets `output` to the best-effort
        // value and returns whether `input` was a valid in-range number.
        // C++ picks the 32- or 64-bit version by type size (e.g. for size_t).
        fn string_to_i32(input: &[u8], output: &mut i32) -> bool;
        fn string_to_u32(input: &[u8], output: &mut u32) -> bool;
        fn string_to_i64(input: &[u8], output: &mut i64) -> bool;
        fn string_to_u64(input: &[u8], output: &mut u64) -> bool;
        fn string_to_u128(input: &[u8], high: &mut u64, low: &mut u64) -> bool;
        fn string16_to_i32(input: &[u16], output: &mut i32) -> bool;
        fn string16_to_u32(input: &[u16], output: &mut u32) -> bool;
        fn string16_to_i64(input: &[u16], output: &mut i64) -> bool;
        fn string16_to_u64(input: &[u16], output: &mut u64) -> bool;

        // Hex string -> integer, with an optional "0x" prefix.
        fn hex_string_to_i32(input: &[u8], output: &mut i32) -> bool;
        fn hex_string_to_u32(input: &[u8], output: &mut u32) -> bool;
        fn hex_string_to_i64(input: &[u8], output: &mut i64) -> bool;
        fn hex_string_to_u64(input: &[u8], output: &mut u64) -> bool;
        fn hex_string_to_u128(input: &[u8], high: &mut u64, low: &mut u64) -> bool;

        fn string_to_double(input: &[u8], output: &mut f64) -> bool;
        fn string16_to_double(input: &[u16], output: &mut f64) -> bool;

        /// `out` must be exactly `2 * bytes.len()` long.
        fn hex_encode_into(bytes: &[u8], out: &mut [u8], uppercase: bool);
        /// `out` must be at least `input.len() / 2` long. Sets `written` to
        /// the number of bytes decoded before any error.
        fn hex_decode_into(input: &[u8], out: &mut [u8], written: &mut usize) -> bool;
    }
}

fn format_i64(value: i64, out: &mut [u8]) -> usize {
    core_impl::format_i64(value, out)
}

fn format_u64(value: u64, out: &mut [u8]) -> usize {
    core_impl::format_u64(value, out)
}

fn format_double_shortest(value: f64, out: &mut [u8]) -> usize {
    core_impl::format_double_shortest(value, out)
}

fn format_double_fixed(value: f64, digits: i32, out: &mut [u8]) -> usize {
    core_impl::format_double_fixed(value, digits, out)
}

fn parse<T: core_impl::ParseInt, C: core_impl::CodeUnit>(
    input: &[C],
    radix: u32,
    output: &mut T,
) -> bool {
    let (value, valid) = core_impl::parse_int(input, radix);
    *output = value;
    valid
}

fn parse_u128(input: &[u8], radix: u32, high: &mut u64, low: &mut u64) -> bool {
    let (value, valid) = core_impl::parse_int::<u128, u8>(input, radix);
    *high = (value >> 64) as u64;
    *low = value as u64;
    valid
}

fn string_to_i32(input: &[u8], output: &mut i32) -> bool {
    parse(input, 10, output)
}
fn string_to_u32(input: &[u8], output: &mut u32) -> bool {
    parse(input, 10, output)
}
fn string_to_i64(input: &[u8], output: &mut i64) -> bool {
    parse(input, 10, output)
}
fn string_to_u64(input: &[u8], output: &mut u64) -> bool {
    parse(input, 10, output)
}
fn string_to_u128(input: &[u8], high: &mut u64, low: &mut u64) -> bool {
    parse_u128(input, 10, high, low)
}
fn string16_to_i32(input: &[u16], output: &mut i32) -> bool {
    parse(input, 10, output)
}
fn string16_to_u32(input: &[u16], output: &mut u32) -> bool {
    parse(input, 10, output)
}
fn string16_to_i64(input: &[u16], output: &mut i64) -> bool {
    parse(input, 10, output)
}
fn string16_to_u64(input: &[u16], output: &mut u64) -> bool {
    parse(input, 10, output)
}

fn hex_string_to_i32(input: &[u8], output: &mut i32) -> bool {
    parse(input, 16, output)
}
fn hex_string_to_u32(input: &[u8], output: &mut u32) -> bool {
    parse(input, 16, output)
}
fn hex_string_to_i64(input: &[u8], output: &mut i64) -> bool {
    parse(input, 16, output)
}
fn hex_string_to_u64(input: &[u8], output: &mut u64) -> bool {
    parse(input, 16, output)
}
fn hex_string_to_u128(input: &[u8], high: &mut u64, low: &mut u64) -> bool {
    parse_u128(input, 16, high, low)
}

fn string_to_double(input: &[u8], output: &mut f64) -> bool {
    let (value, valid) = core_impl::string_to_double8(input);
    *output = value;
    valid
}

fn string16_to_double(input: &[u16], output: &mut f64) -> bool {
    let (value, valid) = core_impl::string_to_double(input, /*wide=*/ true);
    *output = value;
    valid
}

fn hex_encode_into(bytes: &[u8], out: &mut [u8], uppercase: bool) {
    assert_eq!(out.len(), bytes.len() * 2);
    core_impl::hex_encode_into(bytes, out, uppercase)
}

fn hex_decode_into(input: &[u8], out: &mut [u8], written: &mut usize) -> bool {
    let (n, valid) = core_impl::hex_decode_into(input, out);
    *written = n;
    valid
}
