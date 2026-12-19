// Copyright 2020 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef BASE_STRINGS_STRING_SPLIT_INTERNAL_H_
#define BASE_STRINGS_STRING_SPLIT_INTERNAL_H_

#include <stddef.h>

#include <array>
#include <string_view>
#include <vector>

#include "base/base_export.h"
#include "base/containers/span.h"
#include "base/strings/trim_string_internal.h"
#include "base/strings/whitespace_constants.h"

// The splitters below have two implementations:
//
// * At run time, the work is done in Rust (string_split_core.rs), reached
//   through the non-template `SplitChunk()` functions defined in
//   string_split.cc. Pieces come back as offset pairs in a small stack buffer,
//   so the result vector is allocated once, at its exact size, whenever the
//   input has at most `kSplitChunk` pieces.
// * During constant evaluation (the API is `constexpr`, and some callers split
//   in `consteval` code), Rust cannot be called, so the original C++
//   algorithm runs instead.
//
// The two must agree. string_split_unittest.cc covers both, and the Rust port
// was checked against the C++ one with a differential test.

namespace base::internal {

inline constexpr size_t kSplitDone = static_cast<size_t>(-1);
inline constexpr size_t kSplitChunk = 32;

// Writes up to `out.size() / 2` pieces of `input` into `out` as `start, end`
// offset pairs and returns how many. `substr` selects splitting at the whole
// of `delimiter` rather than at any of its characters. `cursor` must be 0 on
// the first call; keep calling until it is `kSplitDone`.
BASE_EXPORT size_t SplitChunk(std::string_view input,
                              std::string_view delimiter,
                              bool substr,
                              bool trim,
                              bool nonempty,
                              size_t& cursor,
                              span<size_t> out);
BASE_EXPORT size_t SplitChunk(std::u16string_view input,
                              std::u16string_view delimiter,
                              bool substr,
                              bool trim,
                              bool nonempty,
                              size_t& cursor,
                              span<size_t> out);

// Run-time splitter shared by all the public split functions.
template <typename OutputStringType, typename CharT>
std::vector<OutputStringType> SplitRuntimeT(
    std::basic_string_view<CharT> input,
    std::basic_string_view<CharT> delimiter,
    bool substr,
    WhitespaceHandling whitespace,
    SplitResult result_type) {
  static_assert(sizeof(CharT) == 1 || sizeof(CharT) == 2);
  auto chunk = [&](size_t& cursor, span<size_t> out) {
    if constexpr (sizeof(CharT) == 1) {
      return SplitChunk(
          std::string_view(reinterpret_cast<const char*>(input.data()),
                           input.size()),
          std::string_view(reinterpret_cast<const char*>(delimiter.data()),
                           delimiter.size()),
          substr, whitespace == TRIM_WHITESPACE,
          result_type == SPLIT_WANT_NONEMPTY, cursor, out);
    } else {
      // char16_t, or wchar_t on Windows.
      return SplitChunk(
          std::u16string_view(reinterpret_cast<const char16_t*>(input.data()),
                              input.size()),
          std::u16string_view(
              reinterpret_cast<const char16_t*>(delimiter.data()),
              delimiter.size()),
          substr, whitespace == TRIM_WHITESPACE,
          result_type == SPLIT_WANT_NONEMPTY, cursor, out);
    }
  };

  std::array<size_t, 2 * kSplitChunk> ranges;
  size_t cursor = 0;
  size_t n = chunk(cursor, ranges);
  std::vector<OutputStringType> result;
  // Exact size when everything fit in one chunk; otherwise let it grow.
  result.reserve(cursor == kSplitDone ? n : 2 * kSplitChunk);
  while (true) {
    for (size_t i = 0; i < n; ++i) {
      const std::basic_string_view<CharT> piece =
          input.substr(ranges[2 * i], ranges[2 * i + 1] - ranges[2 * i]);
      // Pass pointer and size rather than the view itself, which compilers
      // build in memory and reload, stalling on store forwarding.
      result.emplace_back(piece.data(), piece.size());
    }
    if (cursor == kSplitDone) {
      return result;
    }
    n = chunk(cursor, ranges);
  }
}

// Returns either the ASCII or UTF-16 whitespace.
template <typename CharT>
constexpr std::basic_string_view<CharT> WhitespaceForType();

template <>
inline constexpr std::u16string_view WhitespaceForType<char16_t>() {
  return kWhitespaceUTF16;
}
template <>
inline constexpr std::string_view WhitespaceForType<char>() {
  return kWhitespaceASCII;
}

// Compile-time version of `SplitStringT()`, the original C++ algorithm.
template <typename OutputStringType,
          typename T,
          typename CharT = typename T::value_type>
constexpr std::vector<OutputStringType> SplitStringConstexprT(
    T str,
    T delimiter,
    WhitespaceHandling whitespace,
    SplitResult result_type) {
  std::vector<OutputStringType> result;
  if (str.empty()) {
    return result;
  }

  size_t start = 0;
  while (start != std::basic_string<CharT>::npos) {
    size_t end = str.find_first_of(delimiter, start);

    std::basic_string_view<CharT> piece;
    if (end == std::basic_string<CharT>::npos) {
      piece = str.substr(start);
      start = std::basic_string<CharT>::npos;
    } else {
      piece = str.substr(start, end - start);
      start = end + 1;
    }

    if (whitespace == TRIM_WHITESPACE) {
      piece = TrimStringPieceT<std::basic_string_view<CharT>>(
          piece, WhitespaceForType<CharT>(), true, true);
    }

    if (result_type == SPLIT_WANT_ALL || !piece.empty()) {
      result.emplace_back(piece);
    }
  }
  return result;
}

// Compile-time version of `SplitStringUsingSubstrT()`, the original C++
// algorithm.
template <typename OutputStringType,
          typename T,
          typename CharT = typename T::value_type>
constexpr std::vector<OutputStringType> SplitStringUsingSubstrConstexprT(
    T input,
    T delimiter,
    WhitespaceHandling whitespace,
    SplitResult result_type) {
  using Piece = std::basic_string_view<CharT>;
  using size_type = typename Piece::size_type;

  std::vector<OutputStringType> result;
  if (delimiter.size() == 0) {
    result.emplace_back(input);
    return result;
  }

  for (size_type begin_index = 0, end_index = 0; end_index != Piece::npos;
       begin_index = end_index + delimiter.size()) {
    end_index = input.find(delimiter, begin_index);
    Piece term = end_index == Piece::npos
                     ? input.substr(begin_index)
                     : input.substr(begin_index, end_index - begin_index);

    if (whitespace == TRIM_WHITESPACE) {
      term =
          TrimStringPieceT<Piece>(term, WhitespaceForType<CharT>(), true, true);
    }

    if (result_type == SPLIT_WANT_ALL || !term.empty()) {
      result.emplace_back(term);
    }
  }

  return result;
}

// General string splitter template. Can take 8- or 16-bit input, can
// produce the corresponding string or std::string_view output.
template <typename OutputStringType,
          typename T,
          typename CharT = typename T::value_type>
constexpr std::vector<OutputStringType> SplitStringT(
    T str,
    T delimiter,
    WhitespaceHandling whitespace,
    SplitResult result_type) {
  if consteval {
    return SplitStringConstexprT<OutputStringType>(str, delimiter, whitespace,
                                                   result_type);
  } else {
    return SplitRuntimeT<OutputStringType, CharT>(str, delimiter,
                                                  /*substr=*/false, whitespace,
                                                  result_type);
  }
}

template <typename OutputStringType,
          typename T,
          typename CharT = typename T::value_type>
constexpr std::vector<OutputStringType> SplitStringUsingSubstrT(
    T input,
    T delimiter,
    WhitespaceHandling whitespace,
    SplitResult result_type) {
  if consteval {
    return SplitStringUsingSubstrConstexprT<OutputStringType>(
        input, delimiter, whitespace, result_type);
  } else {
    return SplitRuntimeT<OutputStringType, CharT>(input, delimiter,
                                                  /*substr=*/true, whitespace,
                                                  result_type);
  }
}

}  // namespace base::internal

#endif  // BASE_STRINGS_STRING_SPLIT_INTERNAL_H_
