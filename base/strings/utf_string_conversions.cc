// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/strings/utf_string_conversions.h"

#include <stdint.h>

#include <string_view>
#include <tuple>
#include <type_traits>

#include "base/check.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_ostream_operators.h"
#include "base/strings/utf_string_conversions_rust.rs.h"
#include "build/build_config.h"
#include "third_party/rust/cxx/v1/cxx.h"

// The conversions themselves are implemented in Rust, in
// utf_string_conversions_core.rs. This file adapts the C++ string types: it
// asks Rust for the exact output length, sizes the output string once, and
// lets Rust fill it in.

namespace base {

namespace {

// The unsigned integer type with the same size as `Char`, which is how the
// bridge sees each code unit.
template <typename Char>
using CodeUnit = std::conditional_t<
    sizeof(Char) == 1,
    uint8_t,
    std::conditional_t<sizeof(Char) == 2, uint16_t, uint32_t>>;

template <typename Char>
rust::Slice<const CodeUnit<Char>> AsRustSlice(std::basic_string_view<Char> s) {
  return rust::Slice<const CodeUnit<Char>>(
      reinterpret_cast<const CodeUnit<Char>*>(s.data()), s.size());
}

// Replaces `*output` with the conversion of `src`. `len` returns the exact
// output length, and whether `convert` can take its fast path; `convert`
// fills a buffer of that length.
template <typename SrcChar, typename DestChar, typename LenFn, typename ConvFn>
bool UTFConversion(std::basic_string_view<SrcChar> src,
                   std::basic_string<DestChar>* output,
                   LenFn len,
                   ConvFn convert) {
  const auto src_slice = AsRustSlice(src);
  bool fast = false;
  const size_t length = len(src_slice, fast);
  bool success = true;
  output->resize_and_overwrite(length, [&](DestChar* p, size_t n) {
    success = convert(src_slice, fast,
                      rust::Slice<CodeUnit<DestChar>>(
                          reinterpret_cast<CodeUnit<DestChar>*>(p), n));
    return n;
  });
  return success;
}

// Replaces `*output` with the result of `convert`, which writes at most
// `bound` code units and returns how many it wrote. Used for conversions
// from and to UTF-8, which are fastest in one pass into a worst-case buffer.
template <typename SrcChar, typename DestChar, typename ConvFn>
bool UTFConversionWithBound(std::basic_string_view<SrcChar> src,
                            size_t bound,
                            std::basic_string<DestChar>* output,
                            ConvFn convert) {
  bool success = true;
  output->resize_and_overwrite(bound, [&](DestChar* p, size_t n) {
    return convert(AsRustSlice(src),
                   rust::Slice<CodeUnit<DestChar>>(
                       reinterpret_cast<CodeUnit<DestChar>*>(p), n),
                   success);
  });
  // Give back the unused space, if there is enough of it to matter: the
  // allocator would not return less.
  if (output->capacity() - output->size() > output->size() / 8) {
    output->shrink_to_fit();
  }
  return success;
}

// UTF-8 never decodes to more code units than it has bytes.
template <typename DestChar, typename ConvFn>
bool UTFConversionFromUTF8(std::string_view src,
                           std::basic_string<DestChar>* output,
                           ConvFn convert) {
  return UTFConversionWithBound(src, src.size(), output, convert);
}

}  // namespace

// UTF16 <-> UTF8 --------------------------------------------------------------

bool UTF8ToUTF16(const char* src, size_t src_len, std::u16string* output) {
  return UTF8ToUTF16(std::string_view(src, src_len), output);
}

bool UTF8ToUTF16(std::string_view src, std::u16string* output) {
  return UTFConversionFromUTF8(src, output, internal::utf8_to_utf16);
}

std::u16string UTF8ToUTF16(std::string_view utf8) {
  std::u16string ret;
  // Ignore the success flag of this call, it will do the best it can for
  // invalid input, which is what we want here.
  std::ignore = UTF8ToUTF16(utf8, &ret);
  return ret;
}

bool UTF16ToUTF8(const char16_t* src, size_t src_len, std::string* output) {
  return UTF16ToUTF8(std::u16string_view(src, src_len), output);
}

bool UTF16ToUTF8(std::u16string_view src, std::string* output) {
  return UTFConversionWithBound(src,
                                internal::utf16_to_utf8_bound(AsRustSlice(src)),
                                output, internal::utf16_to_utf8);
}

std::string UTF16ToUTF8(std::u16string_view utf16) {
  std::string ret;
  // Ignore the success flag of this call, it will do the best it can for
  // invalid input, which is what we want here.
  std::ignore = UTF16ToUTF8(utf16, &ret);
  return ret;
}

// UTF-16 <-> Wide -------------------------------------------------------------

#if defined(WCHAR_T_IS_16_BIT)
// When wide == UTF-16 the conversions are a NOP.

bool WideToUTF16(const wchar_t* src, size_t src_len, std::u16string* output) {
  return WideToUTF16(std::wstring_view(src, src_len), output);
}

bool WideToUTF16(std::wstring_view src, std::u16string* output) {
  output->assign(src.begin(), src.end());
  return true;
}

std::u16string WideToUTF16(std::wstring_view wide) {
  return std::u16string(wide.begin(), wide.end());
}

bool UTF16ToWide(const char16_t* src, size_t src_len, std::wstring* output) {
  return UTF16ToWide(std::u16string_view(src, src_len), output);
}

bool UTF16ToWide(std::u16string_view src, std::wstring* output) {
  output->assign(src.begin(), src.end());
  return true;
}

std::wstring UTF16ToWide(std::u16string_view utf16) {
  return std::wstring(utf16.begin(), utf16.end());
}

#elif defined(WCHAR_T_IS_32_BIT)

bool WideToUTF16(const wchar_t* src, size_t src_len, std::u16string* output) {
  return WideToUTF16(std::wstring_view(src, src_len), output);
}

bool WideToUTF16(std::wstring_view src, std::u16string* output) {
  return UTFConversion(src, output, internal::utf32_to_utf16_len,
                       internal::utf32_to_utf16);
}

std::u16string WideToUTF16(std::wstring_view wide) {
  std::u16string ret;
  // Ignore the success flag of this call, it will do the best it can for
  // invalid input, which is what we want here.
  std::ignore = WideToUTF16(wide, &ret);
  return ret;
}

bool UTF16ToWide(const char16_t* src, size_t src_len, std::wstring* output) {
  return UTF16ToWide(std::u16string_view(src, src_len), output);
}

bool UTF16ToWide(std::u16string_view src, std::wstring* output) {
  return UTFConversion(src, output, internal::utf16_to_utf32_len,
                       internal::utf16_to_utf32);
}

std::wstring UTF16ToWide(std::u16string_view utf16) {
  std::wstring ret;
  // Ignore the success flag of this call, it will do the best it can for
  // invalid input, which is what we want here.
  std::ignore = UTF16ToWide(utf16, &ret);
  return ret;
}

#endif  // defined(WCHAR_T_IS_32_BIT)

// UTF-8 <-> Wide --------------------------------------------------------------

// UTF8ToWide is the same code, regardless of whether wide is 16 or 32 bits

bool UTF8ToWide(const char* src, size_t src_len, std::wstring* output) {
  return UTF8ToWide(std::string_view(src, src_len), output);
}

bool UTF8ToWide(std::string_view src, std::wstring* output) {
#if defined(WCHAR_T_IS_16_BIT)
  return UTFConversionFromUTF8(src, output, internal::utf8_to_utf16);
#else
  return UTFConversionFromUTF8(src, output, internal::utf8_to_utf32);
#endif
}

std::wstring UTF8ToWide(std::string_view utf8) {
  std::wstring ret;
  // Ignore the success flag of this call, it will do the best it can for
  // invalid input, which is what we want here.
  std::ignore = UTF8ToWide(utf8, &ret);
  return ret;
}

#if defined(WCHAR_T_IS_16_BIT)
// Easy case since we can use the "utf" versions we already wrote above.

bool WideToUTF8(const wchar_t* src, size_t src_len, std::string* output) {
  return WideToUTF8(std::wstring_view(src, src_len), output);
}

bool WideToUTF8(std::wstring_view src, std::string* output) {
  return UTF16ToUTF8(std::u16string_view(as_u16cstr(src), src.size()), output);
}

std::string WideToUTF8(std::wstring_view wide) {
  return UTF16ToUTF8(std::u16string_view(as_u16cstr(wide), wide.size()));
}

#elif defined(WCHAR_T_IS_32_BIT)

bool WideToUTF8(const wchar_t* src, size_t src_len, std::string* output) {
  return WideToUTF8(std::wstring_view(src, src_len), output);
}

bool WideToUTF8(std::wstring_view src, std::string* output) {
  return UTFConversionWithBound(src,
                                internal::utf32_to_utf8_bound(AsRustSlice(src)),
                                output, internal::utf32_to_utf8);
}

std::string WideToUTF8(std::wstring_view wide) {
  std::string ret;
  // Ignore the success flag of this call, it will do the best it can for
  // invalid input, which is what we want here.
  std::ignore = WideToUTF8(wide, &ret);
  return ret;
}

#endif  // defined(WCHAR_T_IS_32_BIT)

std::u16string ASCIIToUTF16(std::string_view ascii) {
  DCHECK(IsStringASCII(ascii)) << ascii;
  return std::u16string(ascii.begin(), ascii.end());
}

std::string UTF16ToASCII(std::u16string_view utf16) {
  DCHECK(IsStringASCII(utf16)) << UTF16ToUTF8(utf16);
  return std::string(utf16.begin(), utf16.end());
}

#if defined(WCHAR_T_IS_16_BIT)
std::wstring ASCIIToWide(std::string_view ascii) {
  DCHECK(IsStringASCII(ascii)) << ascii;
  return std::wstring(ascii.begin(), ascii.end());
}

std::string WideToASCII(std::wstring_view wide) {
  DCHECK(IsStringASCII(wide)) << wide;
  return std::string(wide.begin(), wide.end());
}
#endif  // defined(WCHAR_T_IS_16_BIT)

namespace strings_internal {

void InitializeUtfStringConversionsFeatures() {
  // The Rust implementation always takes the ASCII fast path, so there is
  // nothing to configure. features::kUtfConversionAsciiFastPath is still read
  // by Blink's UTF-8 decoder.
}

}  // namespace strings_internal

}  // namespace base
