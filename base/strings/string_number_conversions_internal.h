// Copyright 2020 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef BASE_STRINGS_STRING_NUMBER_CONVERSIONS_INTERNAL_H_
#define BASE_STRINGS_STRING_NUMBER_CONVERSIONS_INTERNAL_H_

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <string_view>
#include <type_traits>

#include "base/containers/span.h"
#include "base/strings/string_number_conversions_rust.rs.h"
#include "third_party/rust/cxx/v1/cxx.h"

// The conversions are implemented in Rust, in
// string_number_conversions_core.rs, and exposed through the cxx bridge in
// string_number_conversions_rust.rs. These templates adapt them to the
// narrow, UTF-16 and (on Windows) wide string types. Formatting writes into a
// stack buffer, so producing a string allocates only the string itself. The
// buffers are zero-initialized because Rust may not see uninitialized memory
// through a slice.

namespace base::internal {

// Sizes of the output buffers the Rust formatting functions require.
inline constexpr size_t kIntBufferSize = 21;
inline constexpr size_t kShortestDoubleBufferSize = 32;
inline constexpr size_t kFixedDoubleBufferSize = 162;

template <typename CharT>
auto ToRustSlice(std::basic_string_view<CharT> input) {
  if constexpr (sizeof(CharT) == 1) {
    return rust::Slice<const uint8_t>(
        reinterpret_cast<const uint8_t*>(input.data()), input.size());
  } else {
    // char16_t, and wchar_t on Windows, have the same size and
    // representation as uint16_t.
    static_assert(sizeof(CharT) == 2);
    return rust::Slice<const uint16_t>(
        reinterpret_cast<const uint16_t*>(input.data()), input.size());
  }
}

template <size_t N>
rust::Slice<uint8_t> ToRustSlice(std::array<char, N>& buffer) {
  return rust::Slice<uint8_t>(reinterpret_cast<uint8_t*>(buffer.data()), N);
}

// Builds a string of any character type from ASCII bytes.
template <typename STR>
STR ToString(span<const char> chars) {
  return STR(chars.begin(), chars.end());
}

template <typename STR, typename INT>
STR IntToStringT(INT value) {
  static_assert(std::is_integral_v<INT> && sizeof(INT) <= 8);
  std::array<char, kIntBufferSize> buffer{};
  // Rust writes the digits right-aligned and returns where they start.
  size_t start;
  if constexpr (std::is_signed_v<INT>) {
    start = format_i64(static_cast<int64_t>(value), ToRustSlice(buffer));
  } else {
    start = format_u64(static_cast<uint64_t>(value), ToRustSlice(buffer));
  }
  return ToString<STR>(span<const char>(buffer).subspan(start));
}

template <typename STR>
STR DoubleToStringT(double value) {
  std::array<char, kShortestDoubleBufferSize> buffer{};
  const size_t length = format_double_shortest(value, ToRustSlice(buffer));
  return ToString<STR>(span<const char>(buffer).first(length));
}

template <typename STR>
STR DoubleToStringFixedT(double value, int digits) {
  std::array<char, kFixedDoubleBufferSize> buffer{};
  const size_t length = format_double_fixed(value, digits, ToRustSlice(buffer));
  return ToString<STR>(span<const char>(buffer).first(length));
}

// Parses `input` as a decimal (`kHex` false) or hexadecimal integer into
// `output`. Dispatches on the size and signedness of `VALUE`, so that, for
// example, size_t uses the 32- or 64-bit parser as appropriate.
template <bool kHex, typename CharT, typename VALUE>
bool StringToIntT(std::basic_string_view<CharT> input, VALUE& output) {
  static_assert(std::is_integral_v<VALUE>);
  static_assert(sizeof(VALUE) == 4 || sizeof(VALUE) == 8);
  using Fixed = std::conditional_t<
      std::is_signed_v<VALUE>,
      std::conditional_t<sizeof(VALUE) == 4, int32_t, int64_t>,
      std::conditional_t<sizeof(VALUE) == 4, uint32_t, uint64_t>>;
  const auto slice = ToRustSlice(input);
  Fixed value = 0;
  bool valid;
  if constexpr (kHex) {
    static_assert(sizeof(CharT) == 1);
    if constexpr (std::is_same_v<Fixed, int32_t>) {
      valid = hex_string_to_i32(slice, value);
    } else if constexpr (std::is_same_v<Fixed, uint32_t>) {
      valid = hex_string_to_u32(slice, value);
    } else if constexpr (std::is_same_v<Fixed, int64_t>) {
      valid = hex_string_to_i64(slice, value);
    } else {
      valid = hex_string_to_u64(slice, value);
    }
  } else if constexpr (sizeof(CharT) == 1) {
    if constexpr (std::is_same_v<Fixed, int32_t>) {
      valid = string_to_i32(slice, value);
    } else if constexpr (std::is_same_v<Fixed, uint32_t>) {
      valid = string_to_u32(slice, value);
    } else if constexpr (std::is_same_v<Fixed, int64_t>) {
      valid = string_to_i64(slice, value);
    } else {
      valid = string_to_u64(slice, value);
    }
  } else {
    if constexpr (std::is_same_v<Fixed, int32_t>) {
      valid = string16_to_i32(slice, value);
    } else if constexpr (std::is_same_v<Fixed, uint32_t>) {
      valid = string16_to_u32(slice, value);
    } else if constexpr (std::is_same_v<Fixed, int64_t>) {
      valid = string16_to_i64(slice, value);
    } else {
      valid = string16_to_u64(slice, value);
    }
  }
  output = static_cast<VALUE>(value);
  return valid;
}

template <typename CharT, typename VALUE>
bool StringToIntImpl(std::basic_string_view<CharT> input, VALUE& output) {
  return StringToIntT</*kHex=*/false>(input, output);
}

template <typename VALUE>
bool HexStringToIntImpl(std::string_view input, VALUE& output) {
  return StringToIntT</*kHex=*/true>(input, output);
}

template <typename CharT>
bool StringToDoubleImpl(std::basic_string_view<CharT> input, double& output) {
  if constexpr (sizeof(CharT) == 1) {
    return string_to_double(ToRustSlice(input), output);
  } else {
    return string16_to_double(ToRustSlice(input), output);
  }
}

}  // namespace base::internal

#endif  // BASE_STRINGS_STRING_NUMBER_CONVERSIONS_INTERNAL_H_
