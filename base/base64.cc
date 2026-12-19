// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/base64.h"

#include <stddef.h>
#include <stdint.h>

#include <string_view>
#include <utility>

#include "base/base64_rust_shim.rs.h"
#include "base/check.h"
#include "base/check_op.h"
#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/numerics/checked_math.h"
#include "base/strings/string_util.h"
#include "base/strings/string_view_util.h"
#include "third_party/rust/cxx/v1/cxx.h"

// All base64 encoding and decoding is done by the Rust `base64` crate (SIMD
// engine where available), via base/base64_rust_shim.rs.

namespace base {

namespace {

// Largest input for which the padded base64 output length, `(n + 2) / 3 * 4`,
// fits in a `size_t` with room for a trailing NUL.
constexpr size_t kMaxEncodeInputLen = (SIZE_MAX - 1) / 4 * 3;

}  // namespace

std::string Base64Encode(span<const uint8_t> input) {
  std::string output;
  Base64EncodeAppend(input, &output);
  return output;
}

void Base64EncodeAppend(span<const uint8_t> input, std::string* output) {
  // Ensure the encoded length computation below cannot overflow.
  CHECK_LE(input.size(), kMaxEncodeInputLen);

  const size_t encode_data_len =
      internal::base64_simd_encoded_length(input.size());

  const size_t after_size =
      CheckAdd(encode_data_len, output->size()).ValueOrDie();
  output->resize(after_size);

  span<uint8_t> write = as_writable_bytes(span(*output).last(encode_data_len));

  const size_t written_size = internal::base64_simd_encode(
      SpanToRustSlice(input), rust::Slice<uint8_t>(write));
  CHECK_EQ(written_size, write.size());
}

std::string Base64Encode(std::string_view input) {
  return Base64Encode(as_byte_span(input));
}

std::string Base64EncodeEarlyStartup(span<const uint8_t> input) {
  return Base64Encode(input);
}

bool Base64Decode(std::string_view input,
                  std::string* output,
                  Base64DecodePolicy policy) {
  const bool strict = policy == Base64DecodePolicy::kStrict;
  std::string decode_buf;
  decode_buf.resize(internal::base64_simd_decoded_len_estimate(input.size()));

  span<uint8_t> write = as_writable_byte_span(decode_buf);
  rust::Slice<uint8_t> write_slice(write);
  internal::Base64DecodeResult result = internal::base64_simd_decode(
      SpanToRustSlice(as_byte_span(input)), write_slice, strict);

  // Forgiving mode requires whitespace to be stripped prior to decoding. That
  // is skipped above to keep the "happy path" of input without whitespace as
  // fast as possible. Since whitespace in `input` will always cause
  // `base64_simd_decode` to fail, strip whitespace on failure instead. This is
  // not much slower than scanning for whitespace first, even for input with
  // whitespace.
  if (!result.ok && policy == Base64DecodePolicy::kForgiving) {
    // Using `output` here could avoid an allocation when decoding is done
    // in-place, but doing so violates the API contract that `output` is only
    // modified on success.
    std::string input_without_whitespace;
    RemoveChars(input, as_string_view(kInfraAsciiWhitespace),
                &input_without_whitespace);
    // The required decoded size is at most what was computed above, so
    // `decode_buf` fits the decoded bytes at its current size without calling
    // base64_simd_decoded_len_estimate() again.
    CHECK_LE(input_without_whitespace.size(), input.size());
    result = internal::base64_simd_decode(
        SpanToRustSlice(as_byte_span(input_without_whitespace)), write_slice,
        strict);
  }

  if (!result.ok) {
    return false;
  }

  CHECK_LE(result.written, decode_buf.size());

  // Shrinks the buffer and makes it NUL-terminated.
  decode_buf.resize(result.written);
  *output = std::move(decode_buf);
  return true;
}

std::optional<std::vector<uint8_t>> Base64Decode(std::string_view input) {
  std::vector<uint8_t> write_buf(
      internal::base64_simd_decoded_len_estimate(input.size()));
  const internal::Base64DecodeResult result = internal::base64_simd_decode(
      SpanToRustSlice(as_byte_span(input)), rust::Slice<uint8_t>(write_buf),
      /*strict=*/true);
  if (!result.ok) {
    return std::nullopt;
  }

  CHECK_LE(result.written, write_buf.size());

  write_buf.resize(result.written);
  return write_buf;
}

std::optional<std::vector<uint8_t>> Base64DecodeEarlyStartup(
    std::string_view input) {
  return Base64Decode(input);
}

}  // namespace base
