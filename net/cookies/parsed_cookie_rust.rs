// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust cookie line parser behind
//! `net/cookies/parsed_cookie.h`.
//!
//! The logic lives in `parsed_cookie_core.rs`. This file only maps
//! C++-friendly types onto it. Every input is a byte slice and every result
//! is a byte offset into it, so nothing is allocated or copied across the
//! boundary; parsed_cookie.cc copies out the strings it keeps.

mod parsed_cookie_core;

use parsed_cookie_core as core;

#[cxx::bridge(namespace = "net::cookie_parsing")]
mod ffi {
    /// Mirrors the subset of `CookieInclusionStatus::ExclusionReason` that
    /// parsing can produce.
    #[repr(u8)]
    enum Exclusion {
        NoExclusion,
        DisallowedCharacter,
        NoCookieContent,
        NameValuePairExceedsMaxSize,
    }

    /// Mirrors `std::optional<net::NamelessCookieLineParseType>`.
    #[repr(u8)]
    enum NamelessType {
        Unset,
        BareToken,
        BareTokenMatchingAttributeName,
        EqualsPrecedingToken,
        NamelessWithAmbiguousValue,
    }

    /// One kept name/value pair, as byte offsets into the cookie line.
    struct PairSpan {
        name_start: usize,
        name_end: usize,
        value_start: usize,
        value_end: usize,
        /// A `ParsedCookie::AttributeIndex`, or `kNumAttributes` for any
        /// other name (and always for the first pair).
        attribute: u8,
    }

    struct ParseOutcome {
        exclusion: Exclusion,
        attribute_value_too_large: bool,
        nameless_type: NamelessType,
        /// The number of pairs kept. Only the first `pairs.len()` of them are
        /// written; if this is larger, parse again with a larger buffer.
        num_pairs: usize,
    }

    /// A token or value within a string, and where parsing stopped.
    struct ParsedRange {
        /// False if `parse_token` found only whitespace.
        found: bool,
        start: usize,
        end: usize,
        next: usize,
    }

    extern "Rust" {
        /// Parses a whole cookie line into `pairs`. See `ParseOutcome`.
        fn parse_cookie_line(line: &[u8], pairs: &mut [PairSpan]) -> ParseOutcome;

        fn find_first_terminator(s: &[u8]) -> usize;
        /// `ParsedCookie::ParseToken()` over all of `s`.
        fn parse_token(s: &[u8]) -> ParsedRange;
        /// `ParsedCookie::ParseValue()` over all of `s`.
        fn parse_value(s: &[u8]) -> ParsedRange;
        fn parse_token_string(s: &[u8]) -> ParsedRange;
        fn parse_value_string(s: &[u8]) -> ParsedRange;

        fn is_valid_cookie_name(name: &[u8]) -> bool;
        fn is_valid_cookie_value(value: &[u8]) -> bool;
        fn validate_name_value_pair(name: &[u8], value: &[u8]) -> Exclusion;

        /// Clears the index equal to `removed` and shifts later ones down.
        fn remove_attribute_index(indexes: &mut [usize], removed: usize);
        fn ascii_lowercase_in_place(s: &mut [u8]);
    }
}

use ffi::{Exclusion, NamelessType, PairSpan, ParseOutcome, ParsedRange};

fn exclusion(e: core::Exclusion) -> Exclusion {
    match e {
        core::Exclusion::None => Exclusion::NoExclusion,
        core::Exclusion::DisallowedCharacter => Exclusion::DisallowedCharacter,
        core::Exclusion::NoCookieContent => Exclusion::NoCookieContent,
        core::Exclusion::NameValuePairExceedsMaxSize => Exclusion::NameValuePairExceedsMaxSize,
    }
}

fn range(r: std::ops::Range<usize>) -> ParsedRange {
    ParsedRange { found: true, start: r.start, end: r.end, next: r.end }
}

fn parse_cookie_line(line: &[u8], pairs: &mut [PairSpan]) -> ParseOutcome {
    let outcome = core::parse_cookie_line(line, |i, pair| {
        if let Some(out) = pairs.get_mut(i) {
            *out = PairSpan {
                name_start: pair.name.start,
                name_end: pair.name.end,
                value_start: pair.value.start,
                value_end: pair.value.end,
                attribute: pair.attribute as u8,
            };
        }
    });
    ParseOutcome {
        exclusion: exclusion(outcome.exclusion),
        attribute_value_too_large: outcome.attribute_value_too_large,
        nameless_type: match outcome.nameless_type {
            None => NamelessType::Unset,
            Some(core::NamelessType::BareToken) => NamelessType::BareToken,
            Some(core::NamelessType::BareTokenMatchingAttributeName) => {
                NamelessType::BareTokenMatchingAttributeName
            }
            Some(core::NamelessType::EqualsPrecedingToken) => NamelessType::EqualsPrecedingToken,
            Some(core::NamelessType::NamelessWithAmbiguousValue) => {
                NamelessType::NamelessWithAmbiguousValue
            }
        },
        num_pairs: outcome.num_pairs,
    }
}

fn find_first_terminator(s: &[u8]) -> usize {
    core::find_first_terminator(s)
}

fn parse_token(s: &[u8]) -> ParsedRange {
    match core::parse_token(s, 0, s.len()) {
        Some(t) => {
            ParsedRange { found: true, start: t.token.start, end: t.token.end, next: t.next }
        }
        None => ParsedRange { found: false, start: s.len(), end: s.len(), next: s.len() },
    }
}

fn parse_value(s: &[u8]) -> ParsedRange {
    let v = core::parse_value(s, 0, s.len());
    ParsedRange { found: true, start: v.value.start, end: v.value.end, next: v.next }
}

fn parse_token_string(s: &[u8]) -> ParsedRange {
    range(core::parse_token_string(s))
}

fn parse_value_string(s: &[u8]) -> ParsedRange {
    range(core::parse_value_string(s))
}

fn is_valid_cookie_name(name: &[u8]) -> bool {
    core::is_valid_cookie_name(name)
}

fn is_valid_cookie_value(value: &[u8]) -> bool {
    core::is_valid_cookie_value(value)
}

fn validate_name_value_pair(name: &[u8], value: &[u8]) -> Exclusion {
    exclusion(core::validate_name_value_pair(name, value))
}

fn remove_attribute_index(indexes: &mut [usize], removed: usize) {
    core::remove_attribute_index(indexes, removed)
}

fn ascii_lowercase_in_place(s: &mut [u8]) {
    s.make_ascii_lowercase()
}
