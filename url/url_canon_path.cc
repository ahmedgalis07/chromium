// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <optional>
#include <string_view>

#include "url/url_canon.h"
#include "url/url_canon_internal.h"
#include "url/url_canon_rust.rs.h"
#include "url/url_canon_rust_support.h"

// Path canonicalization is implemented in Rust: see
// canonicalize_partial_path_internal() and canonicalize_path() in
// url_canon_core.rs. This file adapts it to the C++ API.

namespace url {

namespace {

// Most paths need no escaping, so the output is about as long as the input.
constexpr size_t kPathSlack = 8;

// The most output one unit of path input can produce: a byte becomes at most
// "%XX"; a UTF-16 unit at most three escaped UTF-8 bytes.
template <typename CHAR>
constexpr size_t kMaxPathOutputPerUnit = sizeof(CHAR) == 1 ? 3 : 9;

template <typename CHAR>
bool DoPartialPathInternal(std::optional<std::basic_string_view<CHAR>> path,
                           size_t path_begin_in_output,
                           CanonMode canon_mode,
                           CanonOutput* output) {
  if (!path.has_value() || path->empty()) {
    return true;
  }
  const auto input = canon_rust::ToRust(*path);
  const uint8_t mode = canon_rust::ToRust(canon_mode);
  const uint8_t features = canon_rust::PathFeatures();
  // ".." can back up over output written before this call, so a second
  // attempt could not start over from the same state: reserve the worst case
  // up front when there is such output.
  const size_t prefix_len = output->length() - path_begin_in_output;
  const size_t size_hint = prefix_len == 0
                               ? path->size() + kPathSlack
                               : path->size() * kMaxPathOutputPerUnit<CHAR>;
  bool success = true;
  canon_rust::AppendWithRust(
      *output, path_begin_in_output, size_hint, [&](rust::Slice<uint8_t> out) {
        canon_rust::CanonResult result;
        if constexpr (sizeof(CHAR) == 1) {
          result =
              canon_rust::partial_path8(input, mode, features, out, prefix_len);
        } else {
          result = canon_rust::partial_path16(input, mode, features, out,
                                              prefix_len);
        }
        success = result.success;
        return result.len;
      });
  return success;
}

template <typename CHAR>
bool DoPartialPath(std::optional<std::basic_string_view<CHAR>> path,
                   CanonOutput* output,
                   Component* out_path) {
  out_path->begin = output->length();
  bool success = DoPartialPathInternal<CHAR>(
      path, out_path->begin,
      // TODO(crbug.com/40063064): Support Non-special URLs.
      CanonMode::kSpecialURL, output);
  out_path->len = output->length() - out_path->begin;
  return success;
}

template <typename CHAR>
bool DoPath(std::optional<std::basic_string_view<CHAR>> path,
            CanonMode canon_mode,
            CanonOutput* output,
            Component* out_path) {
  // URL Standard:
  // - https://url.spec.whatwg.org/#path-start-state
  // - https://url.spec.whatwg.org/#path-state
  out_path->begin = output->length();
  const std::basic_string_view<CHAR> input =
      path.value_or(std::basic_string_view<CHAR>());
  const auto rust_input = canon_rust::ToRust(input);
  const uint8_t mode = canon_rust::ToRust(canon_mode);
  const uint8_t features = input.empty() ? 0 : canon_rust::PathFeatures();
  bool success = true;
  canon_rust::AppendWithRust(
      *output, input.size() + kPathSlack, [&](rust::Slice<uint8_t> out) {
        canon_rust::CanonResult result;
        if constexpr (sizeof(CHAR) == 1) {
          result = canon_rust::path8(rust_input, mode, features, out);
        } else {
          result = canon_rust::path16(rust_input, mode, features, out);
        }
        success = result.success;
        return result.len;
      });
  out_path->len = output->length() - out_path->begin;
  return success;
}

}  // namespace

bool CanonicalizePath(std::optional<std::string_view> path,
                      CanonMode canon_mode,
                      CanonOutput* output,
                      Component* out_path) {
  return DoPath<char>(path, canon_mode, output, out_path);
}

bool CanonicalizePath(std::optional<std::u16string_view> path,
                      CanonMode canon_mode,
                      CanonOutput* output,
                      Component* out_path) {
  return DoPath<char16_t>(path, canon_mode, output, out_path);
}

// TODO(crbug.com/422740114): Remove this after `//net/third_party/quiche` is
// not depending on it.
bool CanonicalizePath(const char* spec,
                      const Component& path,
                      CanonOutput* output,
                      Component* out_path) {
  return DoPath<char>(path.maybe_as_string_view_on(spec),
                      CanonMode::kSpecialURL, output, out_path);
}

bool CanonicalizePath(std::optional<std::string_view> path,
                      CanonOutput* output,
                      Component* out_path) {
  return DoPath<char>(path, CanonMode::kSpecialURL, output, out_path);
}

bool CanonicalizePath(std::optional<std::u16string_view> path,
                      CanonOutput* output,
                      Component* out_path) {
  return DoPath<char16_t>(path, CanonMode::kSpecialURL, output, out_path);
}

bool CanonicalizePartialPath(std::optional<std::string_view> path,
                             CanonOutput* output,
                             Component* out_path) {
  return DoPartialPath<char>(path, output, out_path);
}

bool CanonicalizePartialPath(std::optional<std::u16string_view> path,
                             CanonOutput* output,
                             Component* out_path) {
  return DoPartialPath<char16_t>(path, output, out_path);
}

bool CanonicalizePartialPathInternal(std::string_view path,
                                     size_t path_begin_in_output,
                                     CanonMode canon_mode,
                                     CanonOutput* output) {
  return DoPartialPathInternal<char>(path, path_begin_in_output, canon_mode,
                                     output);
}

bool CanonicalizePartialPathInternal(std::u16string_view path,
                                     size_t path_begin_in_output,
                                     CanonMode canon_mode,
                                     CanonOutput* output) {
  return DoPartialPathInternal<char16_t>(path, path_begin_in_output, canon_mode,
                                         output);
}

}  // namespace url
