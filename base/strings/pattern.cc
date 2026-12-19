// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/strings/pattern.h"

#include <cstdint>
#include <string_view>

#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/strings/pattern_rust.rs.h"
#include "third_party/rust/cxx/v1/cxx.h"

namespace base {

// The matching is implemented in Rust, in pattern_core.rs, and exposed through
// the cxx bridge in pattern_rust.rs. It allocates nothing.

bool MatchPattern(std::string_view eval, std::string_view pattern) {
  return internal::match_pattern_utf8(SpanToRustSlice(as_byte_span(eval)),
                                      SpanToRustSlice(as_byte_span(pattern)));
}

bool MatchPattern(std::u16string_view eval, std::u16string_view pattern) {
  // char16_t and uint16_t have the same size, alignment and representation.
  return internal::match_pattern_utf16(
      rust::Slice<const uint16_t>(
          reinterpret_cast<const uint16_t*>(eval.data()), eval.size()),
      rust::Slice<const uint16_t>(
          reinterpret_cast<const uint16_t*>(pattern.data()), pattern.size()));
}

}  // namespace base
