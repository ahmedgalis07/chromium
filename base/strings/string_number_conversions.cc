// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/strings/string_number_conversions.h"

#include <string>
#include <string_view>

#include "base/check.h"
#include "base/containers/span.h"
#include "base/strings/string_number_conversions_internal.h"

// The conversions themselves are implemented in Rust; see
// string_number_conversions_internal.h.

namespace base {

namespace {

std::string HexEncodeImpl(span<const uint8_t> bytes, bool uppercase) {
  // Each input byte creates two output hex characters. Size the string once
  // and let Rust fill it in place.
  std::string ret(bytes.size() * 2, '\0');
  internal::hex_encode_into(
      rust::Slice<const uint8_t>(bytes.data(), bytes.size()),
      rust::Slice<uint8_t>(reinterpret_cast<uint8_t*>(ret.data()), ret.size()),
      uppercase);
  return ret;
}

// Decodes `input` into `output`, which must have room for `input.size() / 2`
// bytes. Sets `*written` to the number of bytes decoded before any error.
bool HexDecode(std::string_view input, span<uint8_t> output, size_t* written) {
  return internal::hex_decode_into(
      internal::ToRustSlice(input),
      rust::Slice<uint8_t>(output.data(), output.size()), *written);
}

// Appends the bytes decoded from `input` to `output` and returns whether all
// of `input` was valid. On failure, the bytes decoded before the first
// invalid pair are still appended.
template <typename Container>
bool HexStringAppendTo(std::string_view input, Container& output) {
  const size_t old_size = output.size();
  output.resize(old_size + input.size() / 2);
  size_t written = 0;
  const bool valid = HexDecode(
      input, as_writable_byte_span(output).subspan(old_size), &written);
  output.resize(old_size + written);
  return valid;
}

}  // namespace

std::string NumberToString(int value) {
  return internal::IntToStringT<std::string>(value);
}

std::u16string NumberToString16(int value) {
  return internal::IntToStringT<std::u16string>(value);
}

std::string NumberToString(unsigned value) {
  return internal::IntToStringT<std::string>(value);
}

std::u16string NumberToString16(unsigned value) {
  return internal::IntToStringT<std::u16string>(value);
}

std::string NumberToString(long value) {
  return internal::IntToStringT<std::string>(value);
}

std::u16string NumberToString16(long value) {
  return internal::IntToStringT<std::u16string>(value);
}

std::string NumberToString(unsigned long value) {
  return internal::IntToStringT<std::string>(value);
}

std::u16string NumberToString16(unsigned long value) {
  return internal::IntToStringT<std::u16string>(value);
}

std::string NumberToString(long long value) {
  return internal::IntToStringT<std::string>(value);
}

std::u16string NumberToString16(long long value) {
  return internal::IntToStringT<std::u16string>(value);
}

std::string NumberToString(unsigned long long value) {
  return internal::IntToStringT<std::string>(value);
}

std::u16string NumberToString16(unsigned long long value) {
  return internal::IntToStringT<std::u16string>(value);
}

std::string NumberToString(double value) {
  return internal::DoubleToStringT<std::string>(value);
}

std::u16string NumberToString16(double value) {
  return internal::DoubleToStringT<std::u16string>(value);
}

std::string NumberToStringWithFixedPrecision(double value, int digits) {
  return internal::DoubleToStringFixedT<std::string>(value, digits);
}
std::u16string NumberToString16WithFixedPrecision(double value, int digits) {
  return internal::DoubleToStringFixedT<std::u16string>(value, digits);
}

bool StringToInt(std::string_view input, int* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToInt(std::u16string_view input, int* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToUint(std::string_view input, unsigned* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToUint(std::u16string_view input, unsigned* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToInt64(std::string_view input, int64_t* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToInt64(std::u16string_view input, int64_t* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToUint64(std::string_view input, uint64_t* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToUint64(std::u16string_view input, uint64_t* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToSizeT(std::string_view input, size_t* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToSizeT(std::u16string_view input, size_t* output) {
  return internal::StringToIntImpl(input, *output);
}

bool StringToDouble(std::string_view input, double* output) {
  return internal::StringToDoubleImpl(input, *output);
}

bool StringToDouble(std::u16string_view input, double* output) {
  return internal::StringToDoubleImpl(input, *output);
}

std::string HexEncode(span<const uint8_t> bytes) {
  return HexEncodeImpl(bytes, /*uppercase=*/true);
}

std::string HexEncode(std::string_view chars) {
  return HexEncode(base::as_byte_span(chars));
}

std::string HexEncodeLower(base::span<const uint8_t> bytes) {
  return HexEncodeImpl(bytes, /*uppercase=*/false);
}

std::string HexEncodeLower(std::string_view chars) {
  return HexEncodeLower(base::as_byte_span(chars));
}

bool HexStringToInt(std::string_view input, int* output) {
  return internal::HexStringToIntImpl(input, *output);
}

bool HexStringToUInt(std::string_view input, uint32_t* output) {
  return internal::HexStringToIntImpl(input, *output);
}

bool HexStringToInt64(std::string_view input, int64_t* output) {
  return internal::HexStringToIntImpl(input, *output);
}

bool HexStringToUInt64(std::string_view input, uint64_t* output) {
  return internal::HexStringToIntImpl(input, *output);
}

bool HexStringToBytes(std::string_view input, std::vector<uint8_t>* output) {
  DCHECK(output->empty());
  return HexStringAppendTo(input, *output);
}

bool HexStringToString(std::string_view input, std::string* output) {
  DCHECK(output->empty());
  return HexStringAppendTo(input, *output);
}

bool HexStringToSpan(std::string_view input, span<uint8_t> output) {
  if (input.size() / 2 != output.size()) {
    return false;
  }
  size_t written = 0;
  return HexDecode(input, output, &written);
}

}  // namespace base
