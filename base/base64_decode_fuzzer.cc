// Copyright 2017 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <stdint.h>

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/base64.h"
#include "base/check_op.h"
#include "base/containers/span.h"
#include "base/strings/string_view_util.h"
#include "testing/libfuzzer/libfuzzer_base_wrappers.h"

namespace {

void DecodeWithBothPolicies(std::string_view input,
                            bool* strict_ok,
                            std::string* strict_output,
                            bool* forgiving_ok,
                            std::string* forgiving_output,
                            std::optional<std::vector<uint8_t>>* vec_output) {
  *strict_ok = base::Base64Decode(input, strict_output,
                                  base::Base64DecodePolicy::kStrict);
  *forgiving_ok = base::Base64Decode(input, forgiving_output,
                                     base::Base64DecodePolicy::kForgiving);
  *vec_output = base::Base64Decode(input);
  CHECK_EQ(*strict_ok, vec_output->has_value());
  if (*strict_ok) {
    CHECK_EQ(*strict_output, base::as_string_view(vec_output->value()));
  }
}

}  // namespace

DEFINE_LLVM_FUZZER_TEST_ONE_INPUT_SPAN(base::span<const uint8_t> data) {
  const std::string_view input = base::as_string_view(data);

  bool strict_ok = false;
  std::string strict_output;
  bool forgiving_ok = false;
  std::string forgiving_output;
  std::optional<std::vector<uint8_t>> vec_output;
  DecodeWithBothPolicies(input, &strict_ok, &strict_output, &forgiving_ok,
                         &forgiving_output, &vec_output);

  // Forgiving decoding accepts a superset of strict decoding.
  if (strict_ok) {
    CHECK(forgiving_ok);
    CHECK_EQ(strict_output, forgiving_output);
  }
  return 0;
}
