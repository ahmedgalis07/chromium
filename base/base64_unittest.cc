// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/base64.h"

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/compiler_specific.h"
#include "base/numerics/checked_math.h"
#include "base/strings/escape.h"
#include "base/strings/string_view_util.h"
#include "base/test/gtest_util.h"
#include "testing/gmock/include/gmock/gmock.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "third_party/fuzztest/src/fuzztest/fuzztest.h"

namespace base {

TEST(Base64Test, Basic) {
  const std::string kText = "hello world";
  const std::string kBase64Text = "aGVsbG8gd29ybGQ=";

  std::string encoded = Base64Encode(kText);
  EXPECT_EQ(kBase64Text, encoded);

  std::string decoded;
  bool ok = Base64Decode(encoded, &decoded);
  EXPECT_TRUE(ok);
  EXPECT_EQ(kText, decoded);
}

TEST(Base64Test, ForgivingAndStrictDecode) {
  struct {
    const char* in;

    // nullptr indicates a decode failure.
    const char* expected_out_forgiving;
    const char* expected_out_strict;
  } kTestCases[] = {
      // Failures that should apply in all decoding modes:
      //
      // - Characters not in the base64 alphabet
      {"abc&", nullptr, nullptr},
      {"ab-d", nullptr, nullptr},
      // - input len % 4 == 1
      {"abcde", nullptr, nullptr},
      {"a", nullptr, nullptr},

      // Invalid padding causes failure in both modes.
      {"abcd=", nullptr, nullptr},
      {"abcd==", nullptr, nullptr},
      {"abcd===", nullptr, nullptr},
      {"abcd====", nullptr, nullptr},
      {"abcd==============", nullptr, nullptr},
      {"abcde===", nullptr, nullptr},
      {"=", nullptr, nullptr},
      {"====", nullptr, nullptr},
      {"a=", nullptr, nullptr},
      {"a==", nullptr, nullptr},
      {"a===", nullptr, nullptr},
      {"ab=", nullptr, nullptr},
      {"abcde=", nullptr, nullptr},
      {"abcdef=", nullptr, nullptr},
      {"ab=c", nullptr, nullptr},
      {"ab==abcd", nullptr, nullptr},
      {" a b=", nullptr, nullptr},

      // Otherwise, inputs that are multiples of 4 always succeed, this matches
      // kStrict mode.
      {"abcd", "i\xB7\x1D", "i\xB7\x1D"},
      {"abc=", "i\xB7", "i\xB7"},
      {"abcdefgh", "i\xB7\x1Dy\xF8!", "i\xB7\x1Dy\xF8!"},

      // Non-zero trailing bits are ignored in both modes for compatibility
      // with the previous modp_b64 implementation.
      {"ab==", "i", "i"},
      {"abd=", "i\xB7", "i\xB7"},

      // kForgiving mode allows for omitting padding (to a multiple of 4) if
      // len % 4 != 1.
      {"abcdef", "i\xB7\x1Dy", nullptr},
      {"abc", "i\xB7", nullptr},
      {"ab", "i", nullptr},

      // Whitespace should be allowed if kForgiving is set, matching
      // https://infra.spec.whatwg.org/#ascii-whitespace:
      // ASCII whitespace is U+0009 TAB '\t', U+000A LF '\n', U+000C FF '\f',
      // U+000D CR '\r', or U+0020 SPACE ' '.
      {" a b", "i", nullptr},
      {" a bcd", "i\xB7\x1D", nullptr},
      {"ab\t\tc=", "i\xB7", nullptr},
      {"ab c\ndefgh", "i\xB7\x1Dy\xF8!", nullptr},
      {"a\tb\nc\f d\r", "i\xB7\x1D", nullptr},
      {"this should fail", "\xB6\x18\xAC\xB2\x1A.\x95\xD7\xDA\x8A", nullptr},

      // U+000B VT '\v' is _not_ valid whitespace to be stripped.
      {"ab\vcd", nullptr, nullptr},

      // Empty string should yield an empty result.
      {"", "", ""},
  };
  for (const auto& test_case : kTestCases) {
    SCOPED_TRACE(::testing::Message()
                 << "Forgiving: " << EscapeAllExceptUnreserved(test_case.in));
    std::string output;
    bool success =
        Base64Decode(test_case.in, &output, Base64DecodePolicy::kForgiving);
    bool expected_success = test_case.expected_out_forgiving != nullptr;
    EXPECT_EQ(success, expected_success);
    if (expected_success) {
      EXPECT_EQ(output, test_case.expected_out_forgiving);
    }
  }
  for (const auto& test_case : kTestCases) {
    SCOPED_TRACE(::testing::Message()
                 << "Strict: " << EscapeAllExceptUnreserved(test_case.in));
    std::string output;
    bool success =
        Base64Decode(test_case.in, &output, Base64DecodePolicy::kStrict);
    bool expected_success = test_case.expected_out_strict != nullptr;
    EXPECT_EQ(success, expected_success);
    if (expected_success) {
      EXPECT_EQ(output, test_case.expected_out_strict);
    }

    std::optional<std::vector<uint8_t>> optional_output =
        Base64Decode(test_case.in);
    EXPECT_EQ(optional_output.has_value(), expected_success);
    if (expected_success && optional_output.has_value()) {
      EXPECT_EQ(as_string_view(optional_output.value()),
                test_case.expected_out_strict);
    }
  }
}

TEST(Base64Test, Binary) {
  const uint8_t kData[] = {0x00, 0x01, 0xFE, 0xFF};

  std::string binary_encoded = Base64Encode(kData);

  // Check that encoding the same data through the std::string_view interface
  // gives the same results.
  std::string string_piece_encoded = Base64Encode(
      std::string_view(reinterpret_cast<const char*>(kData), sizeof(kData)));

  EXPECT_EQ(binary_encoded, string_piece_encoded);

  EXPECT_THAT(Base64Decode(binary_encoded),
              testing::Optional(testing::ElementsAreArray(kData)));
  EXPECT_THAT(Base64Decode(""), testing::Optional(testing::IsEmpty()));
  EXPECT_FALSE(Base64Decode("invalid base64!"));

  EXPECT_THAT(Base64DecodeEarlyStartup(binary_encoded),
              testing::Optional(testing::ElementsAreArray(kData)));
  EXPECT_THAT(Base64DecodeEarlyStartup(""),
              testing::Optional(testing::IsEmpty()));
  EXPECT_FALSE(Base64DecodeEarlyStartup("invalid base64!").has_value());

  std::string encoded_with_prefix = "PREFIX";
  Base64EncodeAppend(kData, &encoded_with_prefix);
  EXPECT_EQ(encoded_with_prefix, "PREFIX" + binary_encoded);
}

TEST(Base64Test, LargeInputs) {
  // Exercise the scalar/SIMD decode boundary (64-byte encoded threshold) and
  // all 16-byte tail remainders.
  for (size_t size : {45u, 48u, 49u, 50u, 57u, 64u, 96u, 97u, 98u, 1024u}) {
    SCOPED_TRACE(testing::Message() << "size=" << size);
    std::vector<uint8_t> data(size);
    for (size_t i = 0; i < size; ++i) {
      data[i] = static_cast<uint8_t>(i * 37 + 13);
    }

    const std::string encoded = Base64Encode(data);

    std::string decoded_strict;
    ASSERT_TRUE(Base64Decode(encoded, &decoded_strict));
    EXPECT_EQ(decoded_strict, as_string_view(data));

    std::string in_place = encoded;
    ASSERT_TRUE(Base64Decode(in_place, &in_place));
    EXPECT_EQ(in_place, as_string_view(data));

    std::string decoded_forgiving;
    ASSERT_TRUE(Base64Decode(encoded, &decoded_forgiving,
                             Base64DecodePolicy::kForgiving));
    EXPECT_EQ(decoded_forgiving, as_string_view(data));

    std::optional<std::vector<uint8_t>> decoded_vec = Base64Decode(encoded);
    ASSERT_TRUE(decoded_vec.has_value());
    EXPECT_EQ(decoded_vec.value(), data);

    // Exercise forgiving decode with whitespace (triggering retry) and without
    // trailing padding at SIMD lengths, and verify strict mode rejects both.
    std::string encoded_with_whitespace = encoded;
    encoded_with_whitespace.insert(encoded_with_whitespace.size() / 2, "\n ");
    std::string decoded_whitespace;
    ASSERT_TRUE(Base64Decode(encoded_with_whitespace, &decoded_whitespace,
                             Base64DecodePolicy::kForgiving));
    EXPECT_EQ(decoded_whitespace, as_string_view(data));
    std::string strict_whitespace_untouched = "KEEP";
    EXPECT_FALSE(
        Base64Decode(encoded_with_whitespace, &strict_whitespace_untouched));
    EXPECT_EQ(strict_whitespace_untouched, "KEEP");
    EXPECT_FALSE(Base64Decode(encoded_with_whitespace).has_value());

    if (encoded.ends_with('=')) {
      std::string_view unpadded = encoded;
      while (unpadded.ends_with('=')) {
        unpadded.remove_suffix(1);
      }
      std::string decoded_unpadded;
      ASSERT_TRUE(Base64Decode(unpadded, &decoded_unpadded,
                               Base64DecodePolicy::kForgiving));
      EXPECT_EQ(decoded_unpadded, as_string_view(data));
      std::string strict_unpadded_untouched = "KEEP";
      EXPECT_FALSE(Base64Decode(unpadded, &strict_unpadded_untouched));
      EXPECT_EQ(strict_unpadded_untouched, "KEEP");
      EXPECT_FALSE(Base64Decode(unpadded).has_value());
    }

    // Corrupt a byte at the start, middle, and scalar tail of the input and
    // verify rejection in all decode paths.
    for (size_t corrupt_offset : std::array<size_t, 4>{
             0u, 31u, encoded.size() / 2, encoded.size() - 1}) {
      SCOPED_TRACE(testing::Message() << "corrupt_offset=" << corrupt_offset);
      std::string corrupted = encoded;
      corrupted[corrupt_offset] = '!';
      std::string untouched = "KEEP";
      EXPECT_FALSE(Base64Decode(corrupted, &untouched));
      EXPECT_EQ(untouched, "KEEP");
      EXPECT_FALSE(
          Base64Decode(corrupted, &untouched, Base64DecodePolicy::kForgiving));
      EXPECT_EQ(untouched, "KEEP");
      EXPECT_FALSE(Base64Decode(corrupted).has_value());
    }
  }
}

TEST(Base64Test, InPlace) {
  const std::string kText = "hello world";
  const std::string kBase64Text = "aGVsbG8gd29ybGQ=";

  std::string text = Base64Encode(kText);
  EXPECT_EQ(kBase64Text, text);

  bool ok = Base64Decode(text, &text);
  EXPECT_TRUE(ok);
  EXPECT_EQ(text, kText);
}

TEST(Base64Test, Overflow) {
  // `Base64Encode` makes the input larger, which means inputs whose base64
  // output overflows `size_t`. Actually allocating a span of this size will
  // likely fail, but we test it with a fake span and assume a correct
  // implementation will check for overflow before touching the input.
  //
  // Note that, with or without an overflow check, the function will still
  // crash. This test is only meaningful because `EXPECT_CHECK_DEATH` looks for
  // a `CHECK`-based failure.
  // Largest input whose padded base64 length (plus a NUL) fits in `size_t`.
  constexpr size_t kMaxInputLen = (SIZE_MAX - 1) / 4 * 3;
  uint8_t b;
  auto large_span = UNSAFE_TODO(span(&b, kMaxInputLen + 1));
  EXPECT_CHECK_DEATH(Base64Encode(large_span));

  std::string output = "PREFIX";
  EXPECT_CHECK_DEATH(Base64EncodeAppend(large_span, &output));

  // Check `kMaxInputLen` is correct by verifying the padded encoded length
  // computation, plus room for a NUL, doesn't overflow at that size.
  base::CheckedNumeric<size_t> max_len = kMaxInputLen;
  EXPECT_TRUE(((max_len + 2) / 3 * 4 + 1).IsValid());
}

// Checks the decode entry points agree with each other, that failures leave
// the output untouched, and that successful decodes round-trip through
// Base64Encode().
void FuzzBase64DecodeConsistent(std::string_view input,
                                Base64DecodePolicy policy) {
  std::string output = "SENTINEL";
  const bool ok = Base64Decode(input, &output, policy);
  if (!ok) {
    EXPECT_EQ(output, "SENTINEL");
  }

  if (policy == Base64DecodePolicy::kStrict) {
    const std::optional<std::vector<uint8_t>> vec_output = Base64Decode(input);
    EXPECT_EQ(ok, vec_output.has_value());
    if (ok && vec_output.has_value()) {
      EXPECT_EQ(output, as_string_view(vec_output.value()));
    }
  } else {
    // Anything accepted by strict decoding must also be accepted, with the
    // same result, by forgiving decoding.
    std::string strict_output;
    if (Base64Decode(input, &strict_output, Base64DecodePolicy::kStrict)) {
      EXPECT_TRUE(ok);
      EXPECT_EQ(output, strict_output);
    }
  }

  if (ok) {
    std::string round_trip;
    EXPECT_TRUE(Base64Decode(Base64Encode(output), &round_trip));
    EXPECT_EQ(round_trip, output);
  }
}

FUZZ_TEST(Base64FuzzTest, FuzzBase64DecodeConsistent)
    .WithDomains(fuzztest::OneOf(fuzztest::Arbitrary<std::string>(),
                                 fuzztest::StringOf(fuzztest::ElementOf<char>(
                                     {'A',  'B',  'C',  'Z',  'a',  'b', 'c',
                                      'z',  '0',  '9',  '+',  '/',  '=', ' ',
                                      '\t', '\n', '\r', '\f', '\v', '!'}))),
                 fuzztest::ElementOf<Base64DecodePolicy>(
                     {Base64DecodePolicy::kStrict,
                      Base64DecodePolicy::kForgiving}));

}  // namespace base
