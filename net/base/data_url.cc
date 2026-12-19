// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// NOTE: based loosely on mozilla's nsDataChannel.cpp

#include "net/base/data_url.h"

#include <optional>
#include <string>
#include <string_view>

#include "base/base64.h"
#include "base/command_line.h"
#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/strings/escape.h"
#include "base/strings/string_util.h"
#include "net/base/base64.h"
#include "net/base/data_url_rust.rs.h"
#include "net/base/features.h"
#include "net/base/mime_util.h"
#include "net/http/http_response_headers.h"
#include "third_party/rust/cxx/v1/cxx.h"
#include "url/gurl.h"

namespace net {

namespace {

// Determine if we are in the deprecated mode of whitespace removal
// Enterprise policies can enable this command line flag to force
// the old (non-standard compliant) behavior.
bool HasRemoveWhitespaceCommandLineFlag() {
  const base::CommandLine* command_line =
      base::CommandLine::ForCurrentProcess();
  if (!command_line) {
    return false;
  }
  return command_line->HasSwitch(kRemoveWhitespaceForDataURLs);
}

bool IsFurtherOptimizeParsingDataUrlsEnabled() {
  static const bool further_optimize_parsing_enabled =
      base::FeatureList::IsEnabled(features::kFurtherOptimizeParsingDataUrls);
  return further_optimize_parsing_enabled;
}

bool IsDataUrlMimeTypeParameterPreservationEnabled() {
  return base::FeatureList::IsEnabled(
      features::kDataUrlMimeTypeParameterPreservation);
}

// Decodes a base64 body, which may also be percent-encoded.
//
// Per https://fetch.spec.whatwg.org/#data-url-processor, the body is
// percent-decoded, then forgiving-base64 decoded (which skips ASCII
// whitespace). To make as few passes as possible, the body is first decoded
// as is, which works for almost every data URL, and only percent-decoded if
// that fails. Without the FurtherOptimizeParsingDataUrls feature, the first
// attempt is strict, since whitespace and invalid characters make it fail
// anyway.
template <typename Decoder>
bool DecodeBase64Body(std::string_view raw_body,
                      std::string* data,
                      Decoder decode) {
  const base::Base64DecodePolicy first_policy =
      IsFurtherOptimizeParsingDataUrlsEnabled()
          ? base::Base64DecodePolicy::kForgiving
          : base::Base64DecodePolicy::kStrict;
  if (decode(raw_body, data, first_policy)) {
    return true;
  }
  if (raw_body.find('%') == std::string_view::npos) {
    // Percent-decoding would not change the body, so skip the copy, and the
    // retry too when it would repeat the first attempt.
    return first_policy == base::Base64DecodePolicy::kStrict &&
           decode(raw_body, data, base::Base64DecodePolicy::kForgiving);
  }
  std::string unescaped_body = base::UnescapeBinaryURLComponent(raw_body);
  return decode(unescaped_body, data, base::Base64DecodePolicy::kForgiving);
}

}  // namespace

// The header of the URL (MIME type, parameters, charset, base64 flag) is
// parsed in Rust, in data_url_core.rs, through the cxx bridge in
// data_url_rust.rs, and so is decoding of non-base64 bodies. Base64 bodies use
// the C++ (SIMD) decoders.
bool DataURL::Parse(const GURL& url,
                    std::string* mime_type,
                    std::string* charset,
                    std::string* data) {
  if (!url.is_valid() || !url.has_scheme()) {
    return false;
  }

  DCHECK(mime_type->empty());
  DCHECK(charset->empty());
  DCHECK(!data || data->empty());

  // Avoid copying the URL content which can be expensive for large URLs.
  std::string_view content = url.GetContentPiece();

  // These are moved to |mime_type| and |charset| on success.
  std::string mime_type_value;
  std::string charset_value;

  const internal::DataUrlMetadata metadata = internal::parse_data_url_metadata(
      base::SpanToRustSlice(base::as_byte_span(content)),
      IsDataUrlMimeTypeParameterPreservationEnabled(),
      // The switch only matters when the body is decoded.
      data && HasRemoveWhitespaceCommandLineFlag(), mime_type_value,
      charset_value);
  if (!metadata.ok) {
    return false;
  }

  // The caller may not be interested in receiving the data.
  if (data) {
    std::string_view raw_body = content.substr(metadata.body_offset);
    if (metadata.base64) {
      bool decoded =
          base::FeatureList::IsEnabled(features::kSimdutfBase64Support)
              ? DecodeBase64Body(raw_body, data,
                                 [](std::string_view in, std::string* out,
                                    base::Base64DecodePolicy policy) {
                                   return SimdutfBase64Decode(in, out, policy);
                                 })
              : DecodeBase64Body(raw_body, data,
                                 [](std::string_view in, std::string* out,
                                    base::Base64DecodePolicy policy) {
                                   return base::Base64Decode(in, out, policy);
                                 });
      if (!decoded) {
        return false;
      }
    } else {
      // Decoding never makes the body longer, so Rust decodes it in place,
      // in |data|.
      data->assign(raw_body);
      base::span<uint8_t> body = base::as_writable_byte_span(*data);
      size_t written = internal::unescape_data_url_body_in_place(
          rust::Slice<uint8_t>(body), metadata.strip_whitespace);
      data->resize(written);
    }
  }

  *mime_type = std::move(mime_type_value);
  *charset = std::move(charset_value);
  return true;
}

Error DataURL::BuildResponse(const GURL& url,
                             std::string_view method,
                             std::string* mime_type,
                             std::string* charset,
                             std::string* data,
                             scoped_refptr<HttpResponseHeaders>* headers) {
  DCHECK(data);
  DCHECK(!*headers);

  std::string parsed_mime_type;
  if (!DataURL::Parse(url, &parsed_mime_type, charset, data)) {
    return ERR_INVALID_URL;
  }

  DCHECK(!parsed_mime_type.empty());

  // "charset" in the Content-Type header is specified explicitly to follow
  // the "token" ABNF in the HTTP spec. When the DataURL::Parse() call is
  // successful, it's guaranteed that the string in |charset| follows the
  // "token" ABNF.
  std::string content_type = parsed_mime_type;
  if (!charset->empty()) {
    content_type.append(";charset=" + *charset);
  }
  // The terminal double CRLF isn't needed by TryToCreateForDataURL().
  *headers = HttpResponseHeaders::TryToCreateForDataURL(content_type);
  // Above line should always succeed - TryToCreateForDataURL() only fails when
  // there are nulls in the string, and DataURL::Parse() can't return nulls in
  // anything but the |data| argument.
  DCHECK(*headers);

  // Return only the MIME type essence without parameters for compatibility
  // with callers that expect token/token in the MIME type field.
  std::optional<std::string> mime_type_without_parameters =
      ExtractMimeTypeFromMediaType(parsed_mime_type,
                                   /*accept_comma_separated=*/false);
  if (!mime_type_without_parameters) {
    return ERR_INVALID_URL;
  }
  *mime_type = std::move(*mime_type_without_parameters);

  if (base::EqualsCaseInsensitiveASCII(method, "HEAD")) {
    data->clear();
  }

  return OK;
}

}  // namespace net
