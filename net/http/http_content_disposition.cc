// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "net/http/http_content_disposition.h"

#include <string>
#include <string_view>

#include "base/base64.h"
#include "base/check.h"
#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/strings/sys_string_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "net/base/net_string_util.h"
#include "net/http/http_content_disposition_rust.rs.h"
#include "net/http/http_content_disposition_rust_host.h"
#include "net/http/http_response_headers.h"

// The parser itself is in Rust: see http_content_disposition_core.rs. This file
// adapts it to the C++ API and supplies the ICU and //base services it needs.

namespace net {

namespace content_disposition_internal {

namespace {

std::string_view AsStringView(rust::Slice<const uint8_t> s) {
  return std::string_view(reinterpret_cast<const char*>(s.data()), s.size());
}

}  // namespace

bool Base64Decode(rust::Slice<const uint8_t> input, std::string& out) {
  return base::Base64Decode(AsStringView(input), &out);
}

bool ConvertToUtf8(rust::Slice<const uint8_t> text,
                   rust::Slice<const uint8_t> charset,
                   std::string& out) {
  // Like the previous C++ parser, pass the charset as a C string, so it ends
  // at the first NUL byte if it has one.
  return net::ConvertToUtf8(AsStringView(text),
                            std::string(AsStringView(charset)).c_str(), &out);
}

bool ConvertToUtf8AndNormalize(rust::Slice<const uint8_t> text,
                               rust::Slice<const uint8_t> charset,
                               std::string& out) {
  return net::ConvertToUtf8AndNormalize(
      AsStringView(text), std::string(AsStringView(charset)).c_str(), &out);
}

void LegacyToUtf8(rust::Slice<const uint8_t> word,
                  rust::Slice<const uint8_t> referrer_charset,
                  std::string& out) {
  std::string_view encoded_word = AsStringView(word);
  std::u16string utf16_output;
  if (!referrer_charset.empty() &&
      ConvertToUTF16(encoded_word,
                     std::string(AsStringView(referrer_charset)).c_str(),
                     &utf16_output)) {
    out = base::UTF16ToUTF8(utf16_output);
  } else {
    out = base::WideToUTF8(base::SysNativeMBToWide(encoded_word));
  }
}

}  // namespace content_disposition_internal

HttpContentDisposition::HttpContentDisposition(
    const HttpResponseHeaders& headers,
    const std::string& referrer_charset) {
  std::optional<std::string_view> header =
      headers.EnumerateHeader(/*iter=*/nullptr, "Content-Disposition");
  if (header) {
    Parse(*header, referrer_charset, /*first_value_only=*/false);
  }
}

HttpContentDisposition::HttpContentDisposition(
    std::string_view header,
    const std::string& referrer_charset) {
  Parse(header, referrer_charset, /*first_value_only=*/true);
}

HttpContentDisposition::~HttpContentDisposition() = default;

void HttpContentDisposition::Parse(std::string_view header,
                                   const std::string& referrer_charset,
                                   bool first_value_only) {
  DCHECK(type_ == INLINE);
  DCHECK(filename_.empty());
  content_disposition_internal::ParseResult result =
      content_disposition_internal::parse_content_disposition(
          base::SpanToRustSlice(base::as_byte_span(header)),
          base::SpanToRustSlice(base::as_byte_span(referrer_charset)),
          first_value_only, filename_);
  type_ = result.is_attachment ? ATTACHMENT : INLINE;
  parse_result_flags_ = result.flags;
}

}  // namespace net
