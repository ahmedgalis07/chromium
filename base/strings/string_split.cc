// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/strings/string_split.h"

#include <stddef.h>

#include <array>
#include <string_view>

#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/strings/string_split_internal.h"
#include "base/strings/string_split_rust.rs.h"
#include "third_party/rust/cxx/v1/cxx.h"

// The splitting itself is implemented in Rust, in string_split_core.rs, and
// exposed through the cxx bridge in string_split_rust.rs. This file adapts the
// C++ API to it. Rust reports pieces as offsets into the input, so every
// `std::string_view` result points into the caller's buffer as before.

namespace base {

namespace {

namespace rs = internal::rust_split;

rust::Slice<const uint8_t> ToRustSlice(std::string_view text) {
  return SpanToRustSlice(as_byte_span(text));
}

rust::Slice<const uint16_t> ToRustSlice(std::u16string_view text) {
  // SAFETY: char16_t and uint16_t have the same size and representation.
  return rust::Slice<const uint16_t>(
      reinterpret_cast<const uint16_t*>(text.data()), text.size());
}

rust::Slice<size_t> ToRustSlice(span<size_t> out) {
  return rust::Slice<size_t>(out.data(), out.size());
}

// Helper for the various *SplitStringOnce implementations. When returning a
// pair of `std::string_view`, does not include the character at `position`.
std::optional<std::pair<std::string_view, std::string_view>>
SplitStringAtExclusive(std::string_view input, size_t position) {
  if (position == internal::kSplitDone) {
    return std::nullopt;
  }

  return std::pair(input.substr(0, position), input.substr(position + 1));
}

}  // namespace

namespace internal {

size_t SplitChunk(std::string_view input,
                  std::string_view delimiter,
                  bool substr,
                  bool trim,
                  bool nonempty,
                  size_t& cursor,
                  span<size_t> out) {
  return (substr ? rs::split_substr8 : rs::split_any8)(
      ToRustSlice(input), ToRustSlice(delimiter), trim, nonempty, cursor,
      ToRustSlice(out));
}

size_t SplitChunk(std::u16string_view input,
                  std::u16string_view delimiter,
                  bool substr,
                  bool trim,
                  bool nonempty,
                  size_t& cursor,
                  span<size_t> out) {
  return (substr ? rs::split_substr16 : rs::split_any16)(
      ToRustSlice(input), ToRustSlice(delimiter), trim, nonempty, cursor,
      ToRustSlice(out));
}

}  // namespace internal

std::optional<std::pair<std::string_view, std::string_view>> SplitStringOnce(
    std::string_view input,
    char separator) {
  return SplitStringOnce(input, std::string_view(&separator, 1));
}

std::optional<std::pair<std::string_view, std::string_view>> SplitStringOnce(
    std::string_view input,
    std::string_view separators) {
  return SplitStringAtExclusive(
      input, rs::find_first_of(ToRustSlice(input), ToRustSlice(separators)));
}

std::optional<std::pair<std::string_view, std::string_view>> RSplitStringOnce(
    std::string_view input,
    char separator) {
  return RSplitStringOnce(input, std::string_view(&separator, 1));
}

std::optional<std::pair<std::string_view, std::string_view>> RSplitStringOnce(
    std::string_view input,
    std::string_view separators) {
  return SplitStringAtExclusive(
      input, rs::find_last_of(ToRustSlice(input), ToRustSlice(separators)));
}

bool SplitStringIntoKeyValuePairs(std::string_view input,
                                  char key_value_delimiter,
                                  char key_value_pair_delimiter,
                                  StringPairs* key_value_pairs) {
  return SplitStringIntoKeyValuePairsUsingSubstr(
      input, key_value_delimiter,
      std::string_view(&key_value_pair_delimiter, 1), key_value_pairs);
}

bool SplitStringIntoKeyValueViewPairs(std::string_view input,
                                      char key_value_delimiter,
                                      char key_value_pair_delimiter,
                                      StringViewPairs* key_value_pairs) {
  return SplitStringIntoKeyValueViewPairsUsingSubstr(
      input, key_value_delimiter,
      std::string_view(&key_value_pair_delimiter, 1), key_value_pairs);
}

namespace {

// Calls `add(key, value)` for each pair and returns whether every pair had
// both a key delimiter and a value.
template <typename AddPair>
bool ForEachKeyValuePair(std::string_view input,
                         char key_value_delimiter,
                         std::string_view key_value_pair_delimiter,
                         AddPair add) {
  constexpr size_t kPairs = internal::kSplitChunk / 2;
  std::array<size_t, 4 * kPairs> ranges;
  size_t cursor = 0;
  bool success = true;
  const auto rust_input = ToRustSlice(input);
  const auto rust_delimiter = ToRustSlice(key_value_pair_delimiter);
  while (cursor != internal::kSplitDone) {
    const size_t n = rs::split_key_value_pairs(
        rust_input, static_cast<uint8_t>(key_value_delimiter), rust_delimiter,
        cursor, success, ToRustSlice(ranges));
    if (n == 0) {
      break;
    }
    for (size_t i = 0; i < n; ++i) {
      const size_t key = ranges[4 * i], key_end = ranges[4 * i + 1];
      const size_t value = ranges[4 * i + 2], value_end = ranges[4 * i + 3];
      add(input.substr(key, key_end - key),
          input.substr(value, value_end - value));
    }
  }
  return success;
}

}  // namespace

bool SplitStringIntoKeyValuePairsUsingSubstr(
    std::string_view input,
    char key_value_delimiter,
    std::string_view key_value_pair_delimiter,
    StringPairs* key_value_pairs) {
  // Builds the strings directly, without an intermediate vector of views.
  key_value_pairs->clear();
  return ForEachKeyValuePair(input, key_value_delimiter,
                             key_value_pair_delimiter,
                             [&](std::string_view key, std::string_view value) {
                               key_value_pairs->emplace_back(key, value);
                             });
}

bool SplitStringIntoKeyValueViewPairsUsingSubstr(
    std::string_view input,
    char key_value_delimiter,
    std::string_view key_value_pair_delimiter,
    StringViewPairs* key_value_pairs) {
  key_value_pairs->clear();
  return ForEachKeyValuePair(input, key_value_delimiter,
                             key_value_pair_delimiter,
                             [&](std::string_view key, std::string_view value) {
                               key_value_pairs->emplace_back(key, value);
                             });
}

}  // namespace base
