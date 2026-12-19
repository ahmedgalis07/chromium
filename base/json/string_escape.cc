// Copyright 2006-2008 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/json/string_escape.h"

#include <stdint.h>

#include <string>
#include <string_view>

#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/json/json_writer_rust.rs.h"
#include "third_party/rust/cxx/v1/cxx.h"

namespace base {

// The escaping is implemented in Rust, in string_escape_core.rs, and exposed
// through the cxx bridge in json_writer_rust.rs. Rust appends straight to the
// destination string, copying runs that need no escaping in one piece.

namespace {

rust::Slice<const uint8_t> ToRustSlice(std::string_view str) {
  return SpanToRustSlice(as_byte_span(str));
}

rust::Slice<const uint16_t> ToRustSlice(std::u16string_view str) {
  // char16_t and uint16_t have the same size, alignment and representation.
  return rust::Slice<const uint16_t>(
      reinterpret_cast<const uint16_t*>(str.data()), str.size());
}

}  // namespace

bool EscapeJSONString(std::string_view str,
                      bool put_in_quotes,
                      std::string* dest) {
  return internal::escape_json_string(ToRustSlice(str), put_in_quotes, *dest);
}

bool EscapeJSONString(std::u16string_view str,
                      bool put_in_quotes,
                      std::string* dest) {
  return internal::escape_json_string16(ToRustSlice(str), put_in_quotes, *dest);
}

std::string GetQuotedJSONString(std::string_view str) {
  std::string dest;
  // The output will always be at least str.size() + 2 bytes for the quote
  // characters.
  dest.reserve(str.size() + 2);
  EscapeJSONString(str, true, &dest);
  return dest;
}

std::string GetQuotedJSONString(std::u16string_view str) {
  std::string dest;
  // Each UTF-16 code unit becomes at least one byte, plus 2 for the quotes.
  dest.reserve(str.size() + 2);
  EscapeJSONString(str, true, &dest);
  return dest;
}

std::string EscapeBytesAsInvalidJSONString(std::string_view str,
                                           bool put_in_quotes) {
  std::string dest;
  // The output will always be at least str.size() bytes, plus 2 bytes if
  // quoted.
  dest.reserve(str.size() + (put_in_quotes ? 2 : 0));
  internal::escape_bytes_as_invalid_json(ToRustSlice(str), put_in_quotes, dest);
  return dest;
}

}  // namespace base
