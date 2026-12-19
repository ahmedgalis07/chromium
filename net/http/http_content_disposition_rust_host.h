// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef NET_HTTP_HTTP_CONTENT_DISPOSITION_RUST_HOST_H_
#define NET_HTTP_HTTP_CONTENT_DISPOSITION_RUST_HOST_H_

#include <stdint.h>

#include <string>

#include "third_party/rust/cxx/v1/cxx.h"

// Services the Rust Content-Disposition parser
// (http_content_disposition_rust.rs) calls back into C++ for, because they
// depend on ICU or //base. They are defined in http_content_disposition.cc.
// Each writes its result to `out`.
namespace net::content_disposition_internal {

// base::Base64Decode() with the strict policy.
bool Base64Decode(rust::Slice<const uint8_t> input, std::string& out);

// net::ConvertToUtf8().
bool ConvertToUtf8(rust::Slice<const uint8_t> text,
                   rust::Slice<const uint8_t> charset,
                   std::string& out);

// net::ConvertToUtf8AndNormalize().
bool ConvertToUtf8AndNormalize(rust::Slice<const uint8_t> text,
                               rust::Slice<const uint8_t> charset,
                               std::string& out);

// Converts a non-ASCII, non-UTF-8 word through `referrer_charset` if that is
// non-empty and succeeds, and otherwise through the OS native charset.
void LegacyToUtf8(rust::Slice<const uint8_t> word,
                  rust::Slice<const uint8_t> referrer_charset,
                  std::string& out);

}  // namespace net::content_disposition_internal

#endif  // NET_HTTP_HTTP_CONTENT_DISPOSITION_RUST_HOST_H_
