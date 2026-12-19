// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust implementation of `base/strings/pattern.h`.
//! The logic lives in `pattern_core.rs`; see pattern.cc for the C++ side.

mod pattern_core;

#[cxx::bridge(namespace = "base::internal")]
mod ffi {
    extern "Rust" {
        /// `MatchPattern()` on UTF-8 (or arbitrary bytes).
        fn match_pattern_utf8(string: &[u8], pattern: &[u8]) -> bool;
        /// `MatchPattern()` on UTF-16 (or arbitrary code units).
        fn match_pattern_utf16(string: &[u16], pattern: &[u16]) -> bool;
    }
}

fn match_pattern_utf8(string: &[u8], pattern: &[u8]) -> bool {
    pattern_core::match_pattern(string, pattern)
}

fn match_pattern_utf16(string: &[u16], pattern: &[u16]) -> bool {
    pattern_core::match_pattern(string, pattern)
}
