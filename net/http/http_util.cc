// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// The rules for parsing content-types were borrowed from Firefox:
// http://lxr.mozilla.org/mozilla/source/netwerk/base/src/nsURLHelper.cpp#834

#include "net/http/http_util.h"

#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/check_op.h"
#include "base/compiler_specific.h"
#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/strings/strcat.h"
#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "base/strings/stringprintf.h"
#include "base/time/time.h"
#include "net/base/mime_util.h"
#include "net/base/parse_number.h"
#include "net/base/url_util.h"
#include "net/http/http_response_headers.h"
#include "net/http/http_util_rust.rs.h"
#include "third_party/rust/cxx/v1/cxx.h"
#include "url/gurl.h"

// The string parsing in this file (tokens, quoted strings, the header, value
// and name/value tokenizers, header block framing, range headers, content
// codings and Accept-Language lists) is implemented in Rust, in
// http_util_core.rs, and exposed through the cxx bridge in http_util_rust.rs.
// The functions here adapt it to the C++ API: Rust works on byte slices and
// reports offsets into them, or writes into strings sized here.

namespace net {

namespace ffi = http_util_rust;

namespace {

static_assert(std::string::npos == SIZE_MAX,
              "http_util_rust.rs returns usize::MAX for npos");

rust::Slice<const uint8_t> ToRustSlice(std::string_view text) {
  return base::SpanToRustSlice(base::as_byte_span(text));
}

rust::Slice<uint8_t> ToRustSlice(std::string& out) {
  return rust::Slice<uint8_t>(reinterpret_cast<uint8_t*>(out.data()),
                              out.size());
}

std::string_view SubView(std::string_view text, size_t begin, size_t end) {
  return text.substr(begin, end - begin);
}

// Unquotes `str` into `out`, reusing its buffer. Returns false, leaving `out`
// with unspecified contents, if `str` is not a valid quoted-string.
bool UnquoteInto(std::string_view str, bool strict_quotes, std::string& out) {
  // The unquoted string is never longer than the quoted one.
  out.resize(str.size());
  size_t length = ffi::unquote(ToRustSlice(str), strict_quotes,
                               ToRustSlice(out));
  if (length == std::string::npos) {
    return false;
  }
  out.resize(length);
  return true;
}

HttpByteRange ToHttpByteRange(const ffi::ByteRange& r) {
  HttpByteRange range;
  range.set_first_byte_position(r.first);
  range.set_last_byte_position(r.last);
  range.set_suffix_length(r.suffix);
  return range;
}

// Runs one of the content coding parsers. Unless it rejects the value
// outright, clears `encodings` and adds each encoding it reports, lowercased.
ffi::EncodingsStatus ParseEncodings(
    ffi::EncodingsResult (*parse)(rust::Slice<const uint8_t>,
                                  rust::Slice<ffi::Span>),
    std::string_view value,
    std::set<std::string>* encodings) {
  // Header values rarely list more codings than this, so parsing needs no
  // heap allocation. Longer lists are parsed twice.
  std::array<ffi::Span, 8> inline_spans;
  rust::Slice<ffi::Span> spans(inline_spans.data(), inline_spans.size());
  ffi::EncodingsResult result = parse(ToRustSlice(value), spans);
  std::vector<ffi::Span> heap_spans;
  if (result.count > spans.size()) {
    heap_spans.resize(result.count);
    spans = rust::Slice<ffi::Span>(heap_spans.data(), heap_spans.size());
    result = parse(ToRustSlice(value), spans);
  }
  if (result.status == ffi::EncodingsStatus::RejectedUntouched) {
    return result.status;
  }
  encodings->clear();
  for (size_t i = 0; i < result.count; ++i) {
    encodings->insert(
        base::ToLowerASCII(SubView(value, spans[i].begin, spans[i].end)));
  }
  return result.status;
}

}  // namespace

// HttpUtil -------------------------------------------------------------------

std::string HttpUtil::GenerateRequestLine(std::string_view method,
                                          const GURL& url,
                                          bool is_for_get_to_http_proxy) {
  static constexpr char kSuffix[] = " HTTP/1.1\r\n";
  const std::string path = is_for_get_to_http_proxy
                               ? HttpUtil::SpecForRequest(url)
                               : url.PathForRequest();
  return base::StrCat({method, " ", path, kSuffix});
}

// static
std::string HttpUtil::SpecForRequest(const GURL& url) {
  DCHECK(url.is_valid() &&
         (url.SchemeIsHTTPOrHTTPS() || url.SchemeIsWSOrWSS()));
  return SimplifyUrlForRequest(url).spec();
}

// static
void HttpUtil::ParseContentType(std::string_view content_type_str,
                                std::string* mime_type,
                                std::string* charset,
                                bool* had_charset,
                                std::string* boundary) {
  std::string mime_type_value;
  base::StringPairs params;
  bool result = ParseMimeType(content_type_str, &mime_type_value, &params);
  // If the server sent "*/*", it is meaningless, so do not store it.
  // Also, reject a mime-type if it does not include a slash.
  // Some servers give junk after the charset parameter, which may
  // include a comma, so this check makes us a bit more tolerant.
  if (!result || content_type_str == "*/*")
    return;

  std::string charset_value;
  bool type_has_charset = false;
  bool type_has_boundary = false;
  for (const auto& param : params) {
    // Trim LWS from param value, ParseMimeType() leaves WS for quoted-string.
    // TODO(mmenke): Check that name has only valid characters.
    if (!type_has_charset &&
        base::EqualsCaseInsensitiveASCII(param.first, "charset")) {
      type_has_charset = true;
      charset_value = std::string(HttpUtil::TrimLWS(param.second));
      continue;
    }

    if (boundary && !type_has_boundary &&
        base::EqualsCaseInsensitiveASCII(param.first, "boundary")) {
      type_has_boundary = true;
      *boundary = std::string(HttpUtil::TrimLWS(param.second));
      continue;
    }
  }

  // If `mime_type_value` is the same as `mime_type`, then just update
  // `charset`. However, if `charset` is empty and `mime_type` hasn't changed,
  // then don't wipe-out an existing `charset`.
  bool eq = base::EqualsCaseInsensitiveASCII(mime_type_value, *mime_type);
  if (!eq) {
    *mime_type = base::ToLowerASCII(mime_type_value);
  }
  if ((!eq && *had_charset) || type_has_charset) {
    *had_charset = true;
    *charset = base::ToLowerASCII(charset_value);
  }
}

// static
bool HttpUtil::ParseRangeHeader(std::string_view ranges_specifier,
                                std::vector<HttpByteRange>* ranges) {
  // Range headers rarely hold more ranges than this, so parsing needs no heap
  // allocation. Longer lists are parsed twice.
  std::array<ffi::ByteRange, 8> inline_ranges;
  rust::Slice<ffi::ByteRange> parsed(inline_ranges.data(),
                                     inline_ranges.size());
  ffi::RangeHeaderResult result =
      ffi::parse_range_header(ToRustSlice(ranges_specifier), parsed);
  std::vector<ffi::ByteRange> heap_ranges;
  if (result.count > parsed.size()) {
    heap_ranges.resize(result.count);
    parsed = rust::Slice<ffi::ByteRange>(heap_ranges.data(),
                                         heap_ranges.size());
    result = ffi::parse_range_header(ToRustSlice(ranges_specifier), parsed);
  }
  // Ranges before an error are kept, as they always were.
  ranges->reserve(ranges->size() + result.count);
  for (size_t i = 0; i < result.count; ++i) {
    ranges->push_back(ToHttpByteRange(parsed[i]));
  }
  return result.ok && !ranges->empty();
}

// Parses Fetch's "single range header value" for the "bytes" range
// unit. Optional HTTP tab/space around '=' and '-' is accepted only when
// allow_whitespace is true. At least one side of the range must contain
// digits.
std::optional<HttpByteRange> HttpUtil::ParseFetchSingleRange(
    std::string_view range_header_value,
    bool allow_whitespace) {
  ffi::FetchRange range = ffi::parse_fetch_single_range(
      ToRustSlice(range_header_value), allow_whitespace);
  switch (range.kind) {
    case ffi::FetchRangeKind::Suffix:
      return HttpByteRange::Suffix(range.a);
    case ffi::FetchRangeKind::RightUnbounded:
      return HttpByteRange::RightUnbounded(range.a);
    case ffi::FetchRangeKind::Bounded:
      return HttpByteRange::Bounded(range.a, range.b);
    case ffi::FetchRangeKind::Invalid:
      break;
  }
  return std::nullopt;
}

// static
// From RFC 2616 14.16:
// content-range-spec =
//     bytes-unit SP byte-range-resp-spec "/" ( instance-length | "*" )
// byte-range-resp-spec = (first-byte-pos "-" last-byte-pos) | "*"
// instance-length = 1*DIGIT
// bytes-unit = "bytes"
bool HttpUtil::ParseContentRangeHeaderFor206(
    std::string_view content_range_spec,
    int64_t* first_byte_position,
    int64_t* last_byte_position,
    int64_t* instance_length) {
  ffi::ContentRange range =
      ffi::parse_content_range_for_206(ToRustSlice(content_range_spec));
  // All three are -1 unless the header is valid.
  *first_byte_position = range.first;
  *last_byte_position = range.last;
  *instance_length = range.length;
  return range.ok;
}

// static
bool HttpUtil::ParseRetryAfterHeader(const std::string& retry_after_string,
                                     base::Time now,
                                     base::TimeDelta* retry_after) {
  uint32_t seconds;
  base::Time time;
  base::TimeDelta interval;

  if (ParseUint32(retry_after_string, ParseIntFormat::NON_NEGATIVE, &seconds)) {
    interval = base::Seconds(seconds);
  } else if (base::Time::FromUTCString(retry_after_string.c_str(), &time)) {
    interval = time - now;
  } else {
    return false;
  }

  if (interval < base::Seconds(0))
    return false;

  *retry_after = interval;
  return true;
}

// static
std::string HttpUtil::TimeFormatHTTP(base::Time time) {
  static constexpr std::array<char[4], 7> kWeekdayName = {
      "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  static constexpr std::array<char[4], 12> kMonthName = {
      "Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  base::Time::Exploded exploded;
  time.UTCExplode(&exploded);
  return base::StringPrintf(
      "%s, %02d %s %04d %02d:%02d:%02d GMT", kWeekdayName[exploded.day_of_week],
      exploded.day_of_month, kMonthName[exploded.month - 1], exploded.year,
      exploded.hour, exploded.minute, exploded.second);
}

// static
bool HttpUtil::IsMethodSafe(std::string_view method) {
  return ffi::is_method_safe(ToRustSlice(method));
}

// static
bool HttpUtil::IsMethodIdempotent(std::string_view method) {
  return ffi::is_method_idempotent(ToRustSlice(method));
}

// static
bool HttpUtil::IsSafeHeader(std::string_view name, std::string_view value) {
  // The forbidden names and methods come from the fetch standard and are
  // listed in http_util_core.rs.
  return ffi::is_safe_header(ToRustSlice(name), ToRustSlice(value));
}

// static
bool HttpUtil::IsValidHeaderName(std::string_view name) {
  // Check whether the header name is RFC 2616-compliant.
  return HttpUtil::IsToken(name);
}

// static
bool HttpUtil::IsValidHeaderValue(std::string_view value) {
  // Just a sanity check: disallow NUL, CR and LF.
  return ffi::is_valid_header_value(ToRustSlice(value));
}

// static
bool HttpUtil::IsNonCoalescingHeader(std::string_view name) {
  return ffi::is_non_coalescing_header(ToRustSlice(name));
}

// static
void HttpUtil::TrimLWS(std::string::const_iterator* begin,
                       std::string::const_iterator* end) {
  if (*begin >= *end) {
    return;
  }
  std::string_view range(&**begin, static_cast<size_t>(*end - *begin));
  size_t begin_offset = 0;
  size_t end_offset = range.size();
  TrimLWS(range, begin_offset, end_offset);
  *begin += begin_offset;
  *end -= range.size() - end_offset;
}

// static
std::string_view HttpUtil::TrimLWS(std::string_view string) {
  size_t begin_offset = 0;
  size_t end_offset = string.size();
  TrimLWS(string, begin_offset, end_offset);
  return SubView(string, begin_offset, end_offset);
}

// static
void HttpUtil::TrimLWS(std::string_view string,
                       size_t& begin_offset,
                       size_t& end_offset) {
  ffi::trim_lws(ToRustSlice(string), begin_offset, end_offset);
}

bool HttpUtil::IsTokenChar(char c) {
  // See RFC 7230 Sec 3.2.6.
  return ffi::is_token_char(static_cast<uint8_t>(c));
}

// See RFC 7230 Sec 3.2.6 for the definition of |token|.
bool HttpUtil::IsToken(std::string_view string) {
  return ffi::is_token(ToRustSlice(string));
}

// See RFC 5987 Sec 3.2.1 for the definition of |parmname|.
bool HttpUtil::IsParmName(std::string_view str) {
  return ffi::is_parm_name(ToRustSlice(str));
}

// static
std::string HttpUtil::Unquote(std::string_view str) {
  std::string result;
  if (!UnquoteInto(str, /*strict_quotes=*/false, result)) {
    // Same size as `result` already is, so this reuses its buffer.
    result.assign(str);
  }
  return result;
}

// static
bool HttpUtil::StrictUnquote(std::string_view str, std::string* out) {
  std::string result;
  if (!UnquoteInto(str, /*strict_quotes=*/true, result)) {
    return false;
  }
  *out = std::move(result);
  return true;
}

// static
std::string HttpUtil::Quote(std::string_view str) {
  // Escape any backslashes or quotemarks within the string, and then surround
  // with quotes. Sized exactly, so this allocates once.
  std::string escaped(ffi::quoted_len(ToRustSlice(str)), '\0');
  ffi::quote(ToRustSlice(str), ToRustSlice(escaped));
  return escaped;
}

// Find the "http" substring in a status line. This allows for
// some slop at the start. If the "http" string could not be found
// then returns std::string::npos.
// static
size_t HttpUtil::LocateStartOfStatusLine(base::span<const uint8_t> buf) {
  return ffi::locate_start_of_status_line(base::SpanToRustSlice(buf));
}

size_t HttpUtil::LocateEndOfAdditionalHeaders(base::span<const uint8_t> buf,
                                              size_t i) {
  return ffi::locate_end_of_headers(base::SpanToRustSlice(buf), i,
                                    /*accept_empty_header_list=*/true);
}

size_t HttpUtil::LocateEndOfHeaders(base::span<const uint8_t> buf, size_t i) {
  return ffi::locate_end_of_headers(base::SpanToRustSlice(buf), i,
                                    /*accept_empty_header_list=*/false);
}

std::string HttpUtil::AssembleRawHeaders(std::string_view input) {
  // Skips leading slop before the status line, joins continuation lines and
  // uses '\0' as the line terminator (dropping any '\0' in the input). The
  // result is at most two bytes longer than `input`, so it is written in
  // place in one pass and one allocation.
  std::string raw_headers(input.size() + 2, '\0');
  raw_headers.resize(
      ffi::assemble_raw_headers(ToRustSlice(input), ToRustSlice(raw_headers)));
  return raw_headers;
}

std::string HttpUtil::ConvertHeadersBackToHTTPResponse(const std::string& str) {
  std::string disassembled_headers;
  ffi::convert_headers_back_to_http_response(ToRustSlice(str),
                                             disassembled_headers);
  return disassembled_headers;
}

std::string HttpUtil::ExpandLanguageList(std::string_view language_prefs) {
  // Adds each language's primary subtag after it, unless the next language
  // is in the same family, and drops duplicates.
  std::string result;
  ffi::expand_language_list(ToRustSlice(language_prefs), result);
  return result;
}

// TODO(jungshik): This function assumes that the input is a comma separated
// list without any whitespace. As long as it comes from the preference and
// a user does not manually edit the preference file, it's the case. Still,
// we may have to make it more robust.
std::string HttpUtil::GenerateAcceptLanguageHeader(
    std::string_view raw_language_list) {
  std::string result;
  ffi::generate_accept_language_header(ToRustSlice(raw_language_list), result);
  return result;
}

bool HttpUtil::HasStrongValidators(
    HttpVersion version,
    std::optional<std::string_view> etag_header,
    std::optional<std::string_view> last_modified_header,
    std::optional<std::string_view> date_header) {
  if (version < HttpVersion(1, 1))
    return false;

  if (etag_header && !etag_header->empty()) {
    size_t slash = etag_header->find('/');
    if (slash == std::string_view::npos || slash == 0) {
      return true;
    }

    std::string_view trimmed_etag = TrimLWS(etag_header->substr(0, slash));
    if (!base::EqualsCaseInsensitiveASCII(trimmed_etag, "w")) {
      return true;
    }
  }

  base::Time last_modified;
  if (!last_modified_header ||
      !base::Time::FromString(std::string(*last_modified_header).c_str(),
                              &last_modified)) {
    return false;
  }

  base::Time date;
  if (!date_header ||
      !base::Time::FromString(std::string(*date_header).c_str(), &date)) {
    return false;
  }

  // Last-Modified is implicitly weak unless it is at least 60 seconds before
  // the Date value.
  return ((date - last_modified).InSeconds() >= 60);
}

bool HttpUtil::HasValidators(
    HttpVersion version,
    std::optional<std::string_view> etag_header,
    std::optional<std::string_view> last_modified_header) {
  if (version < HttpVersion(1, 0))
    return false;

  base::Time last_modified;
  // Have to construct a C-style string here, since that's what
  // base::Time::FromString requires.
  if (last_modified_header &&
      base::Time::FromString(std::string(*last_modified_header).c_str(),
                             &last_modified)) {
    return true;
  }

  // It is OK to consider an empty string in etag_header to be a missing header
  // since valid ETags are always quoted-strings (see RFC 2616 3.11) and thus
  // empty ETags aren't empty strings (i.e., an empty ETag might be "\"\"").
  return version >= HttpVersion(1, 1) && etag_header && !etag_header->empty();
}

// Functions for histogram initialization.  The code 0 is put in the map to
// track status codes that are invalid.
// TODO(gavinp): Greatly prune the collected codes once we learn which
// ones are not sent in practice, to reduce upload size & memory use.

enum {
  HISTOGRAM_MIN_HTTP_STATUS_CODE = 100,
  HISTOGRAM_MAX_HTTP_STATUS_CODE = 599,
};

// static
base::span<const int> HttpUtil::GetStatusCodesForHistogram() {
  static constexpr auto kCodes = []() {
    std::array<int, HISTOGRAM_MAX_HTTP_STATUS_CODE -
                        HISTOGRAM_MIN_HTTP_STATUS_CODE + 2>
        codes;
    codes[0] = 0;
    for (int i = HISTOGRAM_MIN_HTTP_STATUS_CODE;
         i <= HISTOGRAM_MAX_HTTP_STATUS_CODE; ++i) {
      codes[i - HISTOGRAM_MIN_HTTP_STATUS_CODE + 1] = i;
    }
    return codes;
  }();
  return kCodes;
}

// static
int HttpUtil::MapStatusCodeForHistogram(int code) {
  if (HISTOGRAM_MIN_HTTP_STATUS_CODE <= code &&
      code <= HISTOGRAM_MAX_HTTP_STATUS_CODE)
    return code;
  return 0;
}

// BNF from section 4.2 of RFC 2616:
//
//   message-header = field-name ":" [ field-value ]
//   field-name     = token
//   field-value    = *( field-content | LWS )
//   field-content  = <the OCTETs making up the field-value
//                     and consisting of either *TEXT or combinations
//                     of token, separators, and quoted-string>
//

HttpUtil::HeadersIterator::HeadersIterator(std::string_view headers,
                                           const std::string& line_delimiter)
    : headers_(headers), line_delimiters_(line_delimiter) {}

HttpUtil::HeadersIterator::~HeadersIterator() = default;

bool HttpUtil::HeadersIterator::GetNext() {
  ffi::HeadersState state{pos_, name_begin_, name_end_, values_begin_,
                          values_end_};
  bool found = ffi::headers_next(ToRustSlice(headers_),
                                 ToRustSlice(line_delimiters_), state);
  pos_ = state.pos;
  name_begin_ = state.name_begin;
  name_end_ = state.name_end;
  values_begin_ = state.values_begin;
  values_end_ = state.values_end;
  return found;
}

HttpUtil::ValuesIterator::ValuesIterator(std::string_view values,
                                         char delimiter,
                                         bool ignore_empty_values)
    : values_(values),
      delimiter_(delimiter),
      ignore_empty_values_(ignore_empty_values) {}

HttpUtil::ValuesIterator::ValuesIterator(const ValuesIterator& other) = default;

HttpUtil::ValuesIterator::~ValuesIterator() = default;

bool HttpUtil::ValuesIterator::GetNext() {
  ffi::ValuesState state{pos_, pos_is_delimiter_, value_begin_, value_end_};
  bool found =
      ffi::values_next(ToRustSlice(values_), static_cast<uint8_t>(delimiter_),
                       ignore_empty_values_, state);
  pos_ = state.pos;
  pos_is_delimiter_ = state.is_delim;
  value_begin_ = state.value_begin;
  value_end_ = state.value_end;
  return found;
}

HttpUtil::NameValuePairsIterator::NameValuePairsIterator(std::string_view value,
                                                         char delimiter,
                                                         Values optional_values,
                                                         Quotes strict_quotes)
    : props_(value, delimiter),
      values_optional_(optional_values == Values::NOT_REQUIRED),
      strict_quotes_(strict_quotes == Quotes::STRICT_QUOTES) {}

HttpUtil::NameValuePairsIterator::NameValuePairsIterator(
    const NameValuePairsIterator& other) = default;

HttpUtil::NameValuePairsIterator::~NameValuePairsIterator() = default;

// We expect properties to be formatted as one of:
//   name="value"
//   name='value'
//   name='\'value\''
//   name=value
//   name = value
//   name (if values_optional_ is true)
// Due to buggy implementations found in some embedded devices, we also
// accept values with missing close quotemark (http://crbug.com/39836):
//   name="value
bool HttpUtil::NameValuePairsIterator::GetNext() {
  CHECK(valid_);
  ValuesIterator& p = props_;
  ffi::ValuesState state{p.pos_, p.pos_is_delimiter_, p.value_begin_,
                         p.value_end_};
  ffi::NameValuePair pair = ffi::name_value_pairs_next(
      ToRustSlice(p.values_), static_cast<uint8_t>(p.delimiter_),
      values_optional_, strict_quotes_, state);
  p.pos_ = state.pos;
  p.pos_is_delimiter_ = state.is_delim;
  p.value_begin_ = state.value_begin;
  p.value_end_ = state.value_end;

  if (pair.status == ffi::PairStatus::Valid) {
    name_ = SubView(p.values_, pair.name_begin, pair.name_end);
    value_ = SubView(p.values_, pair.value_begin, pair.value_end);
    value_is_quoted_ = pair.quoted;
    if (value_is_quoted_) {
      // Rust has already checked the quoting (strictly, if required), so
      // this cannot fail. Reuses the buffer from earlier values.
      bool unquoted = UnquoteInto(value_, /*strict_quotes=*/false,
                                  unquoted_value_);
      DCHECK(unquoted);
    } else {
      unquoted_value_.clear();
    }
    return true;
  }

  // State only becomes invalid if there's another element, but parsing it
  // fails. Clear all fields when returning false, regardless of whether
  // `valid` is true or not, since any populated data is no longer valid.
  valid_ = pair.status != ffi::PairStatus::Invalid;
  name_ = std::string_view();
  value_ = std::string_view();
  unquoted_value_.clear();
  value_is_quoted_ = false;
  return false;
}

bool HttpUtil::ParseAcceptEncoding(const std::string& accept_encoding,
                                   std::set<std::string>* allowed_encodings) {
  DCHECK(allowed_encodings);
  ffi::EncodingsStatus status = ParseEncodings(
      &ffi::parse_accept_encoding, accept_encoding, allowed_encodings);
  if (status != ffi::EncodingsStatus::Ok) {
    return false;
  }

  // RFC 7231 5.3.4 "A request without an Accept-Encoding header field implies
  // that the user agent has no preferences regarding content-codings."
  if (allowed_encodings->empty()) {
    allowed_encodings->insert("*");
    return true;
  }

  // Any browser must support "identity".
  allowed_encodings->insert("identity");

  // RFC says gzip == x-gzip; mirror it here for easier matching.
  if (allowed_encodings->find("gzip") != allowed_encodings->end())
    allowed_encodings->insert("x-gzip");
  if (allowed_encodings->find("x-gzip") != allowed_encodings->end())
    allowed_encodings->insert("gzip");

  // RFC says compress == x-compress; mirror it here for easier matching.
  if (allowed_encodings->find("compress") != allowed_encodings->end())
    allowed_encodings->insert("x-compress");
  if (allowed_encodings->find("x-compress") != allowed_encodings->end())
    allowed_encodings->insert("compress");
  return true;
}

bool HttpUtil::ParseContentEncoding(const std::string& content_encoding,
                                    std::set<std::string>* used_encodings) {
  DCHECK(used_encodings);
  return ParseEncodings(&ffi::parse_content_encoding, content_encoding,
                        used_encodings) == ffi::EncodingsStatus::Ok;
}

bool HttpUtil::HeadersContainMultipleCopiesOfField(
    const HttpResponseHeaders& headers,
    const std::string& field_name) {
  size_t it = 0;
  std::optional<std::string_view> field_value =
      headers.EnumerateHeader(&it, field_name);
  if (!field_value) {
    return false;
  }
  // There's at least one `field_name` header.  Check if there are any more
  // such headers, and if so, return true if they have different values.
  std::optional<std::string_view> field_value2;
  while ((field_value2 = headers.EnumerateHeader(&it, field_name))) {
    if (field_value != field_value2)
      return true;
  }
  return false;
}

}  // namespace net
