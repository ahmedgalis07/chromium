// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// The rules for header parsing were borrowed from Firefox:
// http://lxr.mozilla.org/seamonkey/source/netwerk/protocol/http/src/nsHttpResponseHead.cpp
// The rules for parsing content-types were also borrowed from Firefox:
// http://lxr.mozilla.org/mozilla/source/netwerk/base/src/nsURLHelper.cpp#834

#include "net/http/http_response_headers.h"

#include <algorithm>
#include <array>
#include <limits>
#include <optional>
#include <ranges>
#include <string_view>
#include <utility>

#include "base/byte_size.h"
#include "base/compiler_specific.h"
#include "base/containers/span.h"
#include "base/format_macros.h"
#include "base/logging.h"
#include "base/metrics/histogram_macros.h"
#include "base/numerics/safe_conversions.h"
#include "base/pickle.h"
#include "base/strings/escape.h"
#include "base/strings/strcat.h"
#include "base/strings/stringprintf.h"
#include "base/time/time.h"
#include "base/trace_event/trace_event.h"
#include "base/values.h"
#include "net/base/features.h"
#include "net/http/http_byte_range.h"
#include "net/http/http_log_util.h"
#include "net/http/http_response_headers_rust.rs.h"
#include "net/http/http_status_code.h"
#include "net/http/http_util.h"
#include "net/http/structured_headers.h"
#include "net/log/net_log_capture_mode.h"
#include "net/log/net_log_values.h"

using base::Time;

namespace net {

//-----------------------------------------------------------------------------

namespace {

namespace rs = http_response_headers_rust;

constexpr char kActivateStorageAccessHeader[] = "activate-storage-access";

// Annotates a lambda indicating it should always be inlined.
// TODO(ricea): Move to base/compiler_specific.h.
#if !defined(ALWAYS_INLINE_LAMBDA)
#if defined(NDEBUG)
#if __has_cpp_attribute(clang::always_inline)
#define ALWAYS_INLINE_LAMBDA [[clang::always_inline]]
#endif
#endif
#if !defined(ALWAYS_INLINE_LAMBDA)
#define ALWAYS_INLINE_LAMBDA
#endif
#endif

ALWAYS_INLINE bool HasEmbeddedNulls(std::string_view str) {
  // `str.contains()` fails to be inlined on Android 32-bit builds, making this
  // check expensive.
  return std::char_traits<char>::find(str.data(), str.size(), '\0') != nullptr;
}

ALWAYS_INLINE void CheckDoesNotHaveEmbeddedNulls(std::string_view str) {
  // Care needs to be taken when adding values to the raw headers string to
  // make sure it does not contain embeded NULLs. Any embeded '\0' may be
  // understood as line terminators and change how header lines get tokenized.
  CHECK(!HasEmbeddedNulls(str));
}

rs::Bytes RustBytes(std::string_view s) {
  return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

rs::Headers RustHeaders(std::string_view raw,
                        const std::vector<rs::ParsedHeader>& parsed) {
  return {reinterpret_cast<const uint8_t*>(raw.data()), raw.size(),
          parsed.data(), parsed.size()};
}

rs::Out RustOut(base::span<uint8_t> s) {
  return {s.data(), s.size()};
}

rs::Out RustOut(std::string& s) {
  return {reinterpret_cast<uint8_t*>(s.data()), s.size()};
}

rs::ParsedOut RustOut(base::span<rs::ParsedHeader> s) {
  return {s.data(), s.size()};
}

// Whether `s` points into `buffer`, so that rewriting `buffer` in place would
// change it.
bool PointsInto(std::string_view s, const std::string& buffer) {
  const auto p = reinterpret_cast<uintptr_t>(s.data());
  const auto b = reinterpret_cast<uintptr_t>(buffer.data());
  return p >= b && p < b + buffer.size();
}

bool IsContinuation(const rs::ParsedHeader& parsed) {
  return parsed.name_begin == parsed.name_end;
}

// The pieces of a normalized status line after "HTTP/x.y", as views into the
// line that `status` was parsed from. See `rs::StatusLine`.
struct StatusPieces {
  StatusPieces(const rs::StatusLine& status, std::string_view line) {
    switch (status.kind) {
      case rs::StatusKind::MissingStatus:
        DVLOG(1) << "missing response status; assuming 200 OK";
        code = " 200 OK";
        break;
      case rs::StatusKind::MissingCode:
        DVLOG(1) << "missing response status number; assuming 200";
        code = " 200";
        break;
      case rs::StatusKind::Code:
        // The leading space is the one just before the code in a normalized
        // line; `code_begin` is never 0 for a full status line, but is for a
        // Builder's status, so it is written separately.
        code = line.substr(status.code_begin,
                           status.code_end - status.code_begin);
        space_before_code = true;
        text = line.substr(status.text_begin,
                           status.text_end - status.text_begin);
        CheckDoesNotHaveEmbeddedNulls(text);
        break;
    }
  }

  size_t size() const {
    return space_before_code + code.size() + (text.empty() ? 0 : 1 + text.size());
  }

  template <typename Write, typename WriteChar>
  void WriteTo(Write write, WriteChar write_char) const {
    if (space_before_code) {
      write_char(' ');
    }
    write(code);
    if (!text.empty()) {
      write_char(' ');
      write(text);
    }
  }

  std::string_view code;
  std::string_view text;
  bool space_before_code = false;
};

}  // namespace

//-----------------------------------------------------------------------------

HttpResponseHeaders::Builder::Builder(HttpVersion version,
                                      std::string_view status)
    : version_(version), status_(status) {
  DCHECK(version == HttpVersion(1, 0) || version == HttpVersion(1, 1) ||
         version == HttpVersion(2, 0));
}

HttpResponseHeaders::Builder::~Builder() = default;

scoped_refptr<HttpResponseHeaders> HttpResponseHeaders::Builder::Build() {
  return base::MakeRefCounted<HttpResponseHeaders>(BuilderPassKey(), version_,
                                                   status_, headers_);
}

HttpResponseHeaders::HttpResponseHeaders(std::string_view raw_input)
    : response_code_(-1) {
  Parse(raw_input);

  // As it happens right now, there aren't double-constructions of response
  // headers using this constructor, so our counts should also be accurate,
  // without instantiating the histogram in two places.  It is also
  // important that this histogram not collect data in the other
  // constructor, which rebuilds an histogram from a pickle, since
  // that would actually create a double call between the original
  // HttpResponseHeader that was serialized, and initialization of the
  // new object from that pickle.
  std::optional<HttpStatusCode> status_code =
      TryToGetHttpStatusCode(response_code_);
  if (status_code.has_value()) {
    UMA_HISTOGRAM_ENUMERATION("Net.HttpResponseCode2", status_code.value(),
                              net::HttpStatusCode::HTTP_STATUS_CODE_MAX);
  }
}

HttpResponseHeaders::HttpResponseHeaders(base::PickleIterator* iter)
    : response_code_(-1) {
  std::string raw_input;
  if (iter->ReadString(&raw_input))
    Parse(raw_input);
}

HttpResponseHeaders::HttpResponseHeaders(
    BuilderPassKey,
    HttpVersion version,
    std::string_view status,
    base::span<const std::pair<std::string_view, std::string_view>> headers)
    : http_version_(version) {
  // This must match the behaviour of Parse(). We don't use Parse() because
  // avoiding the overhead of parsing is the point of this constructor.

  const rs::StatusLine parsed_status = rs::parse_status(RustBytes(status));
  response_code_ = parsed_status.response_code;
  const StatusPieces status_pieces(parsed_status, status);

  // First calculate how big the output will be so that we can allocate the
  // right amount of memory.
  size_t expected_size = 8;  // "HTTP/x.x"
  expected_size += status_pieces.size();
  expected_size += 2;  // "\0\0" (status line terminator + trailing terminator)
  // Index rather than using a range-based for loop because
  // `base::CheckedContiguousIterator` `operator==` fails to inline on 32-bit
  // Android builds (`-Os`).
  for (size_t i = 0; i < headers.size(); ++i) {
    const auto& [key, value] = headers[i];
    expected_size += key.size();
    expected_size += 1;  // ":"
    expected_size += value.size();
    expected_size += 1;  // "\0"
  }
  // `parsed_` holds 32-bit offsets.
  CHECK_LE(expected_size, std::numeric_limits<uint32_t>::max());

  // The offset of each header line's colon, for the Rust indexer. Header
  // names are not parsed again, since they can be anything the caller passed.
  absl::InlinedVector<uint32_t, 40> colons(headers.size());

  // Now fill in the output.
  const uint16_t major = version.major_value();
  const uint16_t minor = version.minor_value();
  CHECK_LE(major, 9);
  CHECK_LE(minor, 9);
  raw_headers_.resize_and_overwrite(expected_size, [&](char* p, size_t n) {
    // SAFETY: `std::string::resize_and_overwrite` guarantees `[p, p + n)` is
    // valid. Several utility functions require a view of the string, and do
    // not access into the uninitialized portion. Accessing `raw_headers_`
    // inside a call to `resize_and_overwrite()` is undefined behavior.
    const std::string_view raw_headers_view =
        UNSAFE_BUFFERS(std::string_view(p, n));
    size_t pos = 0;

    // Write directly via `char*` rather than `base::span` iterators because
    // `base::CheckedContiguousIterator<char>` fails to inline on 32-bit Android
    // builds (`-Os`), hurting performance. This code is on the hot path for
    // HTTP responses over HTTP/2 and HTTP/3.
    auto write_str = [&] ALWAYS_INLINE_LAMBDA(std::string_view s) {
      CHECK_LE(s.size(), n - pos);
      // SAFETY: `pos + s.size() <= n` is verified by the `CHECK_LE` above.
      UNSAFE_BUFFERS(std::ranges::copy(s, p + pos));
      pos += s.size();
    };
    auto write_char = [&] ALWAYS_INLINE_LAMBDA(char c) {
      CHECK_LT(pos, n);
      // SAFETY: `pos < n` is verified by the `CHECK_LT` above.
      UNSAFE_BUFFERS(p[pos]) = c;
      ++pos;
    };

    write_str("HTTP/");
    write_char('0' + major);
    write_char('.');
    write_char('0' + minor);
    status_pieces.WriteTo(write_str, write_char);
    write_char('\0');

    for (size_t index = 0; index < headers.size(); ++index) {
      // Copy `headers[index]` by value so writes through `char* p` cannot alias
      // `key` or `value`.
      const auto [key, value] = headers[index];
      CHECK_LE(pos, n);
      CHECK_LT(key.size(), n - pos);
      const size_t name_begin = pos;
      write_str(key);
      colons[index] = static_cast<uint32_t>(pos);
      write_char(':');
      CHECK_LT(value.size(), n - pos);
      write_str(value);
      // Check `key:value` together to halve the number of `memchr()` calls.
      ALWAYS_INLINE_CALL CheckDoesNotHaveEmbeddedNulls(
          raw_headers_view.substr(name_begin, pos - name_begin));
      write_char('\0');
    }
    write_char('\0');
    CHECK_EQ(pos, n);
    return n;
  });

  // The HTTP/2 standard disallows header values starting or ending with
  // whitespace (RFC 9113 8.2.1). Hopefully the same is also true of HTTP/3.
  // TODO(crbug.com/40282642): Validate that our implementations actually
  // enforce this constraint, and stop trimming values here.
  const size_t status_line_len = raw_headers_.find('\0') + 1;
  FillParsed([&](base::span<ParsedHeader> out) {
    return rs::index_built_headers(RustBytes(raw_headers_), status_line_len,
                                   colons.data(), colons.size(), RustOut(out));
  });

  DCHECK_EQ('\0', raw_headers_[raw_headers_.size() - 2]);
  DCHECK_EQ('\0', raw_headers_[raw_headers_.size() - 1]);
}

scoped_refptr<HttpResponseHeaders> HttpResponseHeaders::TryToCreate(
    std::string_view headers) {
  // Reject strings with nulls.
  if (HasEmbeddedNulls(headers) ||
      headers.size() > std::numeric_limits<int>::max()) {
    return nullptr;
  }

  return base::MakeRefCounted<HttpResponseHeaders>(
      HttpUtil::AssembleRawHeaders(headers));
}

scoped_refptr<HttpResponseHeaders> HttpResponseHeaders::TryToCreateForDataURL(
    std::string_view content_type) {
  // Reject strings with nulls.
  if (HasEmbeddedNulls(content_type) ||
      content_type.size() > std::numeric_limits<int>::max()) {
    return nullptr;
  }

  constexpr char kStatusLineAndHeaderName[] = "HTTP/1.1 200 OK\0Content-Type:";
  std::string raw_headers =
      base::StrCat({std::string_view(kStatusLineAndHeaderName,
                                     sizeof(kStatusLineAndHeaderName) - 1),
                    content_type, std::string_view("\0\0", 2)});

  return base::MakeRefCounted<HttpResponseHeaders>(raw_headers);
}

void HttpResponseHeaders::Persist(base::Pickle* pickle,
                                  PersistOptions options) {
  if (options == PERSIST_RAW) {
    pickle->WriteString(raw_headers_);
    return;
  }
  std::vector<uint8_t> serialized = Serialize(options);
  pickle->WriteData(serialized);
}

std::vector<uint8_t> HttpResponseHeaders::SerializeForMojoIpc() const {
  return Serialize(PERSIST_SANS_COOKIES);
}

void HttpResponseHeaders::Update(const HttpResponseHeaders& new_headers) {
  DCHECK(new_headers.response_code() == HTTP_NOT_MODIFIED ||
         new_headers.response_code() == HTTP_PARTIAL_CONTENT);

  // Keep our status line, take the headers from `new_headers` that should be
  // updated, then keep our headers that were not updated. The order should
  // not matter.
  const rs::Headers old_headers = RustHeaders(raw_headers_, parsed_);
  const rs::Headers updates =
      RustHeaders(new_headers.raw_headers_, new_headers.parsed_);
  const size_t size = rs::merge_update(old_headers, updates, {});
  std::string merged(size, '\0');
  CHECK_EQ(size, rs::merge_update(old_headers, updates, RustOut(merged)));
  AdoptAndReindex(std::move(merged));
}

void HttpResponseHeaders::RemoveHeader(std::string_view name) {
  // The block is rewritten in place, so `name` must not point into it.
  if (PointsInto(name, raw_headers_)) {
    RemoveHeader(std::string(name));
    return;
  }
  raw_headers_.resize(rs::remove_header_in_place(
      RustHeaders(raw_headers_, parsed_), RustBytes(name)));
  Reindex();
}

void HttpResponseHeaders::RemoveHeaders(
    const std::vector<std::string>& header_names) {
  // Each name followed by a NUL. A name containing a NUL can never match,
  // since header names never do, so it is left out.
  std::string names;
  for (const auto& header_name : header_names) {
    if (!HasEmbeddedNulls(header_name)) {
      names.append(header_name);
      names.push_back('\0');
    }
  }
  raw_headers_.resize(rs::remove_headers_in_place(
      RustHeaders(raw_headers_, parsed_), RustBytes(names)));
  Reindex();
}

void HttpResponseHeaders::RemoveHeaderLine(const std::string& name,
                                           const std::string& value) {
  const rs::Headers headers = RustHeaders(raw_headers_, parsed_);
  const size_t size = rs::remove_header_line(headers, RustBytes(name),
                                             RustBytes(value), {});
  std::string new_raw_headers(size, '\0');
  CHECK_EQ(size, rs::remove_header_line(headers, RustBytes(name),
                                        RustBytes(value),
                                        RustOut(new_raw_headers)));
  AdoptAndReindex(std::move(new_raw_headers));
}

void HttpResponseHeaders::AddHeader(std::string_view name,
                                    std::string_view value) {
  DCHECK(HttpUtil::IsValidHeaderName(name));
  DCHECK(HttpUtil::IsValidHeaderValue(value));

  // Appending may reallocate the block, so `name` and `value` must not point
  // into it.
  if (PointsInto(name, raw_headers_) || PointsInto(value, raw_headers_)) {
    AddHeader(std::string(name), std::string(value));
    return;
  }

  // Replace the final NUL with "name: value\0\0", in place.
  raw_headers_.reserve(raw_headers_.size() + name.size() + value.size() + 3);
  raw_headers_.pop_back();
  raw_headers_.append(name);
  raw_headers_.append(": ");
  raw_headers_.append(value);
  raw_headers_.append(std::string_view("\0\0", 2));
  Reindex();
}

void HttpResponseHeaders::SetHeader(std::string_view name,
                                    std::string_view value) {
  if (PointsInto(name, raw_headers_) || PointsInto(value, raw_headers_)) {
    SetHeader(std::string(name), std::string(value));
    return;
  }
  // RemoveHeader() without re-indexing, since AddHeader() re-indexes anyway.
  raw_headers_.resize(rs::remove_header_in_place(
      RustHeaders(raw_headers_, parsed_), RustBytes(name)));
  AddHeader(name, value);
}

void HttpResponseHeaders::AddCookie(std::string_view cookie_string) {
  AddHeader("Set-Cookie", cookie_string);
}

void HttpResponseHeaders::ReplaceStatusLine(const std::string& new_status) {
  CheckDoesNotHaveEmbeddedNulls(new_status);
  // Rewrite the headers in place, which drops anything that is not a header,
  // as before, then parse them after the new status line.
  raw_headers_.resize(
      rs::remove_headers_in_place(RustHeaders(raw_headers_, parsed_), {}));
  const std::string_view headers =
      std::string_view(raw_headers_).substr(raw_headers_.find('\0') + 1);
  std::string new_raw_headers;
  new_raw_headers.reserve(new_status.size() + 1 + headers.size());
  new_raw_headers.append(new_status);
  new_raw_headers.push_back('\0');
  new_raw_headers.append(headers);
  Parse(new_raw_headers);
}

void HttpResponseHeaders::UpdateWithNewRange(const HttpByteRange& byte_range,
                                             int64_t resource_size,
                                             bool replace_status_line) {
  DCHECK(byte_range.IsValid());
  DCHECK(byte_range.HasFirstBytePosition());
  DCHECK(byte_range.HasLastBytePosition());

  const char kLengthHeader[] = "Content-Length";
  const char kRangeHeader[] = "Content-Range";

  RemoveHeader(kLengthHeader);
  RemoveHeader(kRangeHeader);

  int64_t start = byte_range.first_byte_position();
  int64_t end = byte_range.last_byte_position();
  int64_t range_len = end - start + 1;

  if (replace_status_line)
    ReplaceStatusLine("HTTP/1.1 206 Partial Content");

  AddHeader(kRangeHeader,
            base::StringPrintf("bytes %" PRId64 "-%" PRId64 "/%" PRId64, start,
                               end, resource_size));
  AddHeader(kLengthHeader, base::StringPrintf("%" PRId64, range_len));
}

void HttpResponseHeaders::Parse(std::string_view raw_input) {
  // The status line is everything up to the first NUL. `has_headers` is true
  // if there is any data following it; ParseStatusLine() uses it to decide if
  // an HTTP/0.9 response is really HTTP/1.0.
  const size_t line_end = raw_input.find('\0');
  const bool has_headers =
      (line_end != std::string::npos && (line_end + 1) != raw_input.size() &&
       raw_input[line_end + 1] != '\0');
  const std::string_view line = raw_input.substr(0, line_end);
  const rs::StatusLine status =
      rs::parse_status_line(RustBytes(line), has_headers);
  http_version_ = HttpVersion(status.major, status.minor);
  response_code_ = status.response_code;
  const StatusPieces status_pieces(status, line);

  const std::string_view rest = line_end == std::string::npos
                                    ? std::string_view()
                                    : raw_input.substr(line_end + 1);
  // The result must end with a double NUL. Count the NULs it already ends
  // with: those at the end of `rest`, plus the status line's own terminator if
  // `rest` is all NULs.
  size_t trailing_nulls = 0;
  while (trailing_nulls < 2 && trailing_nulls < rest.size() &&
         rest[rest.size() - 1 - trailing_nulls] == '\0') {
    ++trailing_nulls;
  }
  if (trailing_nulls == rest.size()) {
    ++trailing_nulls;
  }
  const size_t padding = trailing_nulls >= 2 ? 0 : 2 - trailing_nulls;

  // Build the normalized block in one exactly sized allocation, and drop any
  // previous one.
  std::string raw_headers;
  const size_t status_line_len = 8 + status_pieces.size() + 1;
  raw_headers.reserve(status_line_len + rest.size() + padding);
  raw_headers.append("HTTP/");
  raw_headers.push_back(static_cast<char>('0' + status.major));
  raw_headers.push_back('.');
  raw_headers.push_back(static_cast<char>('0' + status.minor));
  status_pieces.WriteTo(
      [&](std::string_view s) { raw_headers.append(s); },
      [&](char c) { raw_headers.push_back(c); });
  raw_headers.push_back('\0');
  raw_headers.append(rest);
  raw_headers.append(padding, '\0');
  raw_headers_ = std::move(raw_headers);

  FillParsed([&](base::span<ParsedHeader> out) {
    return rs::index_headers(RustBytes(raw_headers_), status_line_len,
                             RustOut(out));
  });

  DCHECK_EQ('\0', raw_headers_[raw_headers_.size() - 2]);
  DCHECK_EQ('\0', raw_headers_[raw_headers_.size() - 1]);
}

void HttpResponseHeaders::Reindex() {
  const size_t status_line_len = raw_headers_.find('\0') + 1;
  // Re-parsing a normalized status line gives the same line, except that
  // HTTP/0.9 is only kept while there are no headers.
  if (http_version_ == HttpVersion(0, 9) &&
      raw_headers_[status_line_len] != '\0') {
    raw_headers_.replace(5, 3, "1.0");
    http_version_ = HttpVersion(1, 0);
  }
  FillParsed([&](base::span<ParsedHeader> out) {
    return rs::index_headers(RustBytes(raw_headers_), status_line_len,
                             RustOut(out));
  });
  DCHECK_EQ('\0', raw_headers_[raw_headers_.size() - 2]);
  DCHECK_EQ('\0', raw_headers_[raw_headers_.size() - 1]);
}

void HttpResponseHeaders::AdoptAndReindex(std::string raw_headers) {
  raw_headers_ = std::move(raw_headers);
  Reindex();
}

template <typename IndexFn>
void HttpResponseHeaders::FillParsed(IndexFn index) {
  // `parsed_` holds 32-bit offsets.
  CHECK_LE(raw_headers_.size(), std::numeric_limits<uint32_t>::max());
  // Nearly all responses have fewer header values than this, so they are
  // indexed once, into the stack, and copied into an exactly sized vector.
  // Larger ones are indexed a second time, straight into `parsed_`.
  std::array<ParsedHeader, 64> stack{};
  const size_t n = index(base::span<ParsedHeader>(stack));
  if (n <= stack.size()) {
    parsed_.assign(stack.begin(), stack.begin() + n);
    return;
  }
  HeaderList parsed(n);
  CHECK_EQ(n, index(base::span<ParsedHeader>(parsed)));
  parsed_ = std::move(parsed);
}

std::optional<std::string> HttpResponseHeaders::GetNormalizedHeader(
    std::string_view name) const {
  // If you hit this assertion, please use EnumerateHeader instead!
  DCHECK(!HttpUtil::IsNonCoalescingHeader(name));

  // Most values fit in the stack buffer, so they are joined in one call and
  // copied into an exactly sized string. Longer ones are joined again,
  // straight into the result.
  const rs::Headers headers = RustHeaders(raw_headers_, parsed_);
  std::array<uint8_t, 256> stack;
  const size_t size =
      rs::normalized_header(headers, RustBytes(name), RustOut(stack));
  if (size == std::numeric_limits<size_t>::max()) {
    return std::nullopt;
  }
  std::optional<std::string> value;
  if (size <= stack.size()) {
    value.emplace(reinterpret_cast<const char*>(stack.data()), size);
  } else {
    value.emplace(size, '\0');
    CHECK_EQ(size, rs::normalized_header(headers, RustBytes(name),
                                         RustOut(*value)));
  }
  return value;
}

std::string HttpResponseHeaders::GetStatusLine() const {
  // copy up to the null byte.
  return std::string(raw_headers_.c_str());
}

std::string HttpResponseHeaders::GetStatusText() const {
  // GetStatusLine() is already normalized, so it has the format:
  // '<http_version> SP <response_code>' or
  // '<http_version> SP <response_code> SP <status_text>'.
  std::string status_text = GetStatusLine();
  // Seek to beginning of <response_code>.
  std::string::const_iterator begin = std::ranges::find(status_text, ' ');
  std::string::const_iterator end = status_text.end();
  CHECK(begin != end);
  ++begin;
  CHECK(begin != end);
  // See if there is another space.
  begin = std::find(begin, end, ' ');
  if (begin == end)
    return std::string();
  ++begin;
  CHECK(begin != end);
  return std::string(begin, end);
}

bool HttpResponseHeaders::EnumerateHeaderLines(size_t* iter,
                                               std::string* name,
                                               std::string* value) const {
  size_t i = *iter;
  if (i == parsed_.size())
    return false;

  DCHECK(!IsContinuation(parsed_[i]));

  name->assign(header_name(parsed_[i]));

  size_t value_begin = parsed_[i].value_begin;
  size_t value_end = parsed_[i].value_end;
  while (++i < parsed_.size() && IsContinuation(parsed_[i]))
    value_end = parsed_[i].value_end;

  value->assign(subrange(value_begin, value_end));

  *iter = i;
  return true;
}

std::optional<std::string_view> HttpResponseHeaders::EnumerateHeader(
    size_t* iter,
    std::string_view name) const {
  size_t i;
  if (!iter || !*iter) {
    i = FindHeader(0, name);
  } else {
    i = *iter;
    if (i >= parsed_.size()) {
      i = std::string::npos;
    } else if (!IsContinuation(parsed_[i])) {
      i = FindHeader(i, name);
    }
  }

  if (i == std::string::npos) {
    return std::nullopt;
  }

  if (iter)
    *iter = i + 1;
  return header_value(parsed_[i]);
}

bool HttpResponseHeaders::EnumerateHeader(size_t* iter,
                                          std::string_view name,
                                          std::string* value) const {
  std::optional<std::string_view> result = EnumerateHeader(iter, name);
  if (!result) {
    value->clear();
    return false;
  }
  value->assign(*result);
  return true;
}

bool HttpResponseHeaders::HasHeaderValue(std::string_view name,
                                         std::string_view value) const {
  // The value has to be an exact match.  This is important since
  // 'cache-control: no-cache' != 'cache-control: no-cache="foo"'
  return rs::has_header_value(
      RustHeaders(raw_headers_, parsed_),
      RustBytes(name), RustBytes(value));
}

bool HttpResponseHeaders::HasHeader(std::string_view name) const {
  return FindHeader(0, name) != std::string::npos;
}

HttpResponseHeaders::~HttpResponseHeaders() = default;

size_t HttpResponseHeaders::FindHeader(size_t from,
                                       std::string_view search) const {
  return rs::find_header(
      RustHeaders(raw_headers_, parsed_), from,
      RustBytes(search));
}

std::string_view HttpResponseHeaders::subrange(size_t begin, size_t end) const {
  return std::string_view(raw_headers_).substr(begin, end - begin);
}

std::vector<uint8_t> HttpResponseHeaders::Serialize(
    PersistOptions options) const {
  CHECK(options != PERSIST_RAW);
  // The result is the status line and a subset of the headers, so it is
  // never longer than `raw_headers_`.
  std::vector<uint8_t> blob(raw_headers_.size());
  blob.resize(rs::serialize(
      RustHeaders(raw_headers_, parsed_), options,
      RustOut(base::span<uint8_t>(blob))));
  return blob;
}

std::string_view HttpResponseHeaders::header_name(
    const ParsedHeader& parsed) const {
  return subrange(parsed.name_begin, parsed.name_end);
}

std::string_view HttpResponseHeaders::header_value(
    const ParsedHeader& parsed) const {
  return subrange(parsed.value_begin, parsed.value_end);
}

std::optional<base::TimeDelta>
HttpResponseHeaders::GetCacheControlHeaderValueForTesting(
    const std::string_view directive) const {
  const int64_t seconds = rs::cache_control_seconds(
      RustHeaders(raw_headers_, parsed_),
      RustBytes(directive));
  if (seconds < 0) {
    return std::nullopt;
  }
  return base::Seconds(seconds);
}

void HttpResponseHeaders::GetMimeTypeAndCharset(std::string* mime_type,
                                                std::string* charset) const {
  mime_type->clear();
  charset->clear();

  std::optional<std::string> combined_value =
      GetNormalizedHeader("content-type");
  if (!combined_value) {
    return;
  }

  bool had_charset = false;
  HttpUtil::ValuesIterator it(*combined_value, ',',
                              /*ignore_empty_values=*/true);
  while (it.GetNext()) {
    HttpUtil::ParseContentType(it.value(), mime_type, charset, &had_charset,
                               /*boundary=*/nullptr);
  }
}

bool HttpResponseHeaders::GetMimeType(std::string* mime_type) const {
  std::string unused;
  GetMimeTypeAndCharset(mime_type, &unused);
  return !mime_type->empty();
}

bool HttpResponseHeaders::GetCharset(std::string* charset) const {
  std::string unused;
  GetMimeTypeAndCharset(&unused, charset);
  return !charset->empty();
}

bool HttpResponseHeaders::IsRedirect(std::string* location) const {
  if (!IsRedirectResponseCode(response_code_))
    return false;

  // If we lack a Location header, then we can't treat this as a redirect.
  // We assume that the first non-empty location value is the target URL that
  // we want to follow.  TODO(darin): Is this consistent with other browsers?
  size_t i = std::string::npos;
  do {
    i = FindHeader(++i, "location");
    if (i == std::string::npos)
      return false;
    // If the location value is empty, then it doesn't count.
  } while (parsed_[i].value_begin == parsed_[i].value_end);

  if (location) {
    auto location_strpiece = header_value(parsed_[i]);
    // Escape any non-ASCII characters to preserve them.  The server should
    // only be returning ASCII here, but for compat we need to do this.
    //
    // The URL parser escapes things internally, but it expect the bytes to be
    // valid UTF-8, so encoding errors turn into replacement characters before
    // escaping. Escaping here preserves the bytes as-is. See
    // https://crbug.com/942073#c14.
    *location = base::EscapeNonASCII(location_strpiece);
  }

  return true;
}

bool HttpResponseHeaders::HasStorageAccessRetryHeader(
    const std::string* expected_origin) const {
  std::optional<std::string> header_value =
      GetNormalizedHeader(kActivateStorageAccessHeader);
  if (!header_value) {
    return false;
  }
  const std::optional<structured_headers::ParameterizedItem> item =
      structured_headers::ParseItem(*header_value);
  if (!item) {
    return false;
  }
  if (const std::string* token = item->item.GetIfToken();
      !token || *token != "retry") {
    return false;
  }
  return std::ranges::any_of(
      item->params, [&](const auto& key_and_value) -> bool {
        const auto& [key, value] = key_and_value;
        if (key != "allowed-origin") {
          return false;
        }
        if (const std::string* token = value.GetIfToken();
            token && *token == "*") {
          return true;
        }
        if (!expected_origin) {
          return false;
        }
        const std::string* string = value.GetIfString();
        return string && *string == *expected_origin;
      });
}

// static
bool HttpResponseHeaders::IsRedirectResponseCode(int response_code) {
  // Users probably want to see 300 (multiple choice) pages, so we don't count
  // them as redirects that need to be followed.
  return (response_code == HTTP_MOVED_PERMANENTLY ||
          response_code == HTTP_FOUND || response_code == HTTP_SEE_OTHER ||
          response_code == HTTP_TEMPORARY_REDIRECT ||
          response_code == HTTP_PERMANENT_REDIRECT);
}

// From RFC 2616 section 13.2.4:
//
// The calculation to determine if a response has expired is quite simple:
//
//   response_is_fresh = (freshness_lifetime > current_age)
//
// Of course, there are other factors that can force a response to always be
// validated or re-fetched.
//
// From RFC 5861 section 3, a stale response may be used while revalidation is
// performed in the background if
//
//   freshness_lifetime + stale_while_revalidate > current_age
//
ValidationType HttpResponseHeaders::RequiresValidation(
    Time request_time,
    Time response_time,
    Time current_time) const {
  FreshnessLifetimes lifetimes = GetFreshnessLifetimes(response_time);
  if (lifetimes.freshness.is_zero() && lifetimes.staleness.is_zero())
    return VALIDATION_SYNCHRONOUS;

  base::TimeDelta age =
      GetCurrentAge(request_time, response_time, current_time);

  if (lifetimes.freshness > age)
    return VALIDATION_NONE;

  if (lifetimes.freshness + lifetimes.staleness > age)
    return VALIDATION_ASYNCHRONOUS;

  return VALIDATION_SYNCHRONOUS;
}

// From RFC 2616 section 13.2.4:
//
// The max-age directive takes priority over Expires, so if max-age is present
// in a response, the calculation is simply:
//
//   freshness_lifetime = max_age
//
// Otherwise, if Expires is present in the response, the calculation is:
//
//   freshness_lifetime = expires_value - date_value
//
// Note that neither of these calculations is vulnerable to clock skew, since
// all of the information comes from the origin server.
//
// Also, if the response does have a Last-Modified time, the heuristic
// expiration value SHOULD be no more than some fraction of the interval since
// that time. A typical setting of this fraction might be 10%:
//
//   freshness_lifetime = (date_value - last_modified_value) * 0.10
//
// If the stale-while-revalidate directive is present, then it is used to set
// the |staleness| time, unless it overridden by another directive.
//
HttpResponseHeaders::FreshnessLifetimes
HttpResponseHeaders::GetFreshnessLifetimes(Time response_time) const {
  FreshnessLifetimes lifetimes;
  // Check for headers that force a response to never be fresh.  For backwards
  // compat, we treat "Pragma: no-cache" as a synonym for "Cache-Control:
  // no-cache" even though RFC 2616 does not specify it. "Cache-Control:
  // immutable" overrides the legacy Pragma behavior when the
  // kCacheControlImmutable feature is enabled.
  // TODO(crbug.com/41253661): Override LOAD_VALIDATE_CACHE load flag when
  // immutable.

  const rs::CacheControl cache_control = rs::cache_control(
      RustHeaders(raw_headers_, parsed_));
  if (cache_control.has_restriction) {
    return lifetimes;
  }

  const bool must_revalidate = cache_control.must_revalidate;
  if (cache_control.pragma_no_cache &&
      (!cache_control.immutable ||
       !base::FeatureList::IsEnabled(features::kCacheControlImmutable))) {
    return lifetimes;
  }
  // Cache-Control directive must_revalidate overrides stale-while-revalidate.
  if (!must_revalidate && cache_control.stale_while_revalidate >= 0) {
    lifetimes.staleness = base::Seconds(cache_control.stale_while_revalidate);
  }

  // NOTE: "Cache-Control: max-age" overrides Expires, so we only check the
  // Expires header after checking for max-age in GetFreshnessLifetimes.  This
  // is important since "Expires: <date in the past>" means not fresh, but
  // it should not trump a max-age value.
  if (cache_control.max_age >= 0) {
    lifetimes.freshness = base::Seconds(cache_control.max_age);
    return lifetimes;
  }

  // If there is no Date header, then assume that the server response was
  // generated at the time when we received the response.
  Time date_value = GetDateValue().value_or(response_time);

  std::optional<Time> expires_value = GetExpiresValue();
  if (expires_value) {
    // The expires value can be a date in the past!
    if (expires_value > date_value) {
      lifetimes.freshness = expires_value.value() - date_value;
      return lifetimes;
    }

    DCHECK_EQ(base::TimeDelta(), lifetimes.freshness);
    return lifetimes;
  }

  // From RFC 2616 section 13.4:
  //
  //   A response received with a status code of 200, 203, 206, 300, 301 or 410
  //   MAY be stored by a cache and used in reply to a subsequent request,
  //   subject to the expiration mechanism, unless a cache-control directive
  //   prohibits caching.
  //   ...
  //   A response received with any other status code (e.g. status codes 302
  //   and 307) MUST NOT be returned in a reply to a subsequent request unless
  //   there are cache-control directives or another header(s) that explicitly
  //   allow it.
  //
  // From RFC 2616 section 14.9.4:
  //
  //   When the must-revalidate directive is present in a response received by
  //   a cache, that cache MUST NOT use the entry after it becomes stale to
  //   respond to a subsequent request without first revalidating it with the
  //   origin server. (I.e., the cache MUST do an end-to-end revalidation every
  //   time, if, based solely on the origin server's Expires or max-age value,
  //   the cached response is stale.)
  //
  // https://datatracker.ietf.org/doc/draft-reschke-http-status-308/ is an
  // experimental RFC that adds 308 permanent redirect as well, for which "any
  // future references ... SHOULD use one of the returned URIs."
  if ((response_code_ == HTTP_OK ||
       response_code_ == HTTP_NON_AUTHORITATIVE_INFORMATION ||
       response_code_ == HTTP_PARTIAL_CONTENT) &&
      !must_revalidate) {
    // TODO(darin): Implement a smarter heuristic.
    std::optional<Time> last_modified_value = GetLastModifiedValue();
    if (last_modified_value) {
      // The last-modified value can be a date in the future!
      if (last_modified_value.value() <= date_value) {
        lifetimes.freshness = (date_value - last_modified_value.value()) / 10;
        return lifetimes;
      }
    }
  }

  // These responses are implicitly fresh (unless otherwise overruled):
  if (response_code_ == HTTP_MULTIPLE_CHOICES ||
      response_code_ == HTTP_MOVED_PERMANENTLY ||
      response_code_ == HTTP_PERMANENT_REDIRECT ||
      response_code_ == HTTP_GONE) {
    lifetimes.freshness = base::TimeDelta::Max();
    lifetimes.staleness = base::TimeDelta();  // It should never be stale.
    return lifetimes;
  }

  // Our heuristic freshness estimate for this resource is 0 seconds, in
  // accordance with common browser behaviour. However, stale-while-revalidate
  // may still apply.
  DCHECK_EQ(base::TimeDelta(), lifetimes.freshness);
  return lifetimes;
}

// From RFC 7234 section 4.2.3:
//
// The following data is used for the age calculation:
//
//    age_value
//
//       The term "age_value" denotes the value of the Age header field
//       (Section 5.1), in a form appropriate for arithmetic operation; or
//       0, if not available.
//
//    date_value
//
//       The term "date_value" denotes the value of the Date header field,
//       in a form appropriate for arithmetic operations.  See Section
//       7.1.1.2 of [RFC7231] for the definition of the Date header field,
//       and for requirements regarding responses without it.
//
//    now
//
//       The term "now" means "the current value of the clock at the host
//       performing the calculation".  A host ought to use NTP ([RFC5905])
//       or some similar protocol to synchronize its clocks to Coordinated
//       Universal Time.
//
//    request_time
//
//       The current value of the clock at the host at the time the request
//       resulting in the stored response was made.
//
//    response_time
//
//       The current value of the clock at the host at the time the
//       response was received.
//
//    The age is then calculated as
//
//     apparent_age = max(0, response_time - date_value);
//     response_delay = response_time - request_time;
//     corrected_age_value = age_value + response_delay;
//     corrected_initial_age = max(apparent_age, corrected_age_value);
//     resident_time = now - response_time;
//     current_age = corrected_initial_age + resident_time;
//
base::TimeDelta HttpResponseHeaders::GetCurrentAge(Time request_time,
                                                   Time response_time,
                                                   Time current_time) const {
  // If there is no Date header, then assume that the server response was
  // generated at the time when we received the response.
  Time date_value = GetDateValue().value_or(response_time);

  // If there is no Age header, then assume age is zero.
  base::TimeDelta age_value = GetAgeValue().value_or(base::TimeDelta());

  base::TimeDelta apparent_age =
      std::max(base::TimeDelta(), response_time - date_value);
  base::TimeDelta response_delay = response_time - request_time;
  base::TimeDelta corrected_age_value = age_value + response_delay;
  base::TimeDelta corrected_initial_age =
      std::max(apparent_age, corrected_age_value);
  base::TimeDelta resident_time = current_time - response_time;
  base::TimeDelta current_age = corrected_initial_age + resident_time;

  return current_age;
}

std::optional<base::TimeDelta> HttpResponseHeaders::GetMaxAgeValue() const {
  return GetCacheControlHeaderValueForTesting(kMaxAge);
}

std::optional<base::TimeDelta> HttpResponseHeaders::GetAgeValue() const {
  std::optional<std::string> value;
  if (!(value = EnumerateHeader(nullptr, "Age"))) {
    return std::nullopt;
  }

  // Parse the delta-seconds as 1*DIGIT, saturating at UINT32_MAX. This is
  // similar to what RFC 2616 says in section 14.6 for how caches should
  // transmit values that overflow.
  const int64_t seconds = rs::parse_age(RustBytes(*value));
  if (seconds < 0) {
    return std::nullopt;
  }
  return base::Seconds(seconds);
}

std::optional<Time> HttpResponseHeaders::GetDateValue() const {
  return GetTimeValuedHeader("Date");
}

std::optional<Time> HttpResponseHeaders::GetLastModifiedValue() const {
  return GetTimeValuedHeader("Last-Modified");
}

std::optional<Time> HttpResponseHeaders::GetExpiresValue() const {
  return GetTimeValuedHeader("Expires");
}

std::optional<base::TimeDelta>
HttpResponseHeaders::GetStaleWhileRevalidateValue() const {
  return GetCacheControlHeaderValueForTesting(kStaleWhileRevalidate);
}

std::optional<Time> HttpResponseHeaders::GetTimeValuedHeader(
    const std::string& name) const {
  std::optional<std::string_view> value;
  if (!(value = EnumerateHeader(nullptr, name))) {
    return std::nullopt;
  }

  // In case of parsing the Expires header value, an invalid string 0 should be
  // treated as expired according to the RFC 9111 section 5.3 as below:
  //
  // > A cache recipient MUST interpret invalid date formats, especially the
  // > value "0", as representing a time in the past (i.e., "already expired").
  if (name == "Expires" && *value == "0") {
    return Time::Min();
  }

  // When parsing HTTP dates it's beneficial to default to GMT because:
  // 1. RFC2616 3.3.1 says times should always be specified in GMT
  // 2. Only counter-example incorrectly appended "UTC" (crbug.com/153759)
  // 3. When adjusting cookie expiration times for clock skew
  //    (crbug.com/135131) this better matches our cookie expiration
  //    time parser which ignores timezone specifiers and assumes GMT.
  // 4. This is exactly what Firefox does.
  // TODO(pauljensen): The ideal solution would be to return std::nullopt if the
  // timezone could not be understood so as to avoid making other calculations
  // based on an incorrect time.  This would require modifying the time
  // library or duplicating the code. (http://crbug.com/158327)
  Time result;
  return Time::FromUTCString(std::string(*value).c_str(), &result)
             ? std::make_optional(result)
             : std::nullopt;
}

// We accept the first value of "close" or "keep-alive" in a Connection or
// Proxy-Connection header, in that order. Obeying "keep-alive" in HTTP/1.1 or
// "close" in 1.0 is not strictly standards-compliant, but we'd like to
// avoid looking at the Proxy-Connection header whenever it is reasonable to do
// so.
// TODO(ricea): Measure real-world usage of the "Proxy-Connection" header,
// with a view to reducing support for it in order to make our Connection header
// handling more RFC 7230 compliant.
bool HttpResponseHeaders::IsKeepAlive() const {
  // NOTE: It is perhaps risky to assume that a Proxy-Connection header is
  // meaningful when we don't know that this response was from a proxy, but
  // Mozilla also does this, so we'll do the same.
  if (http_version_ < HttpVersion(1, 0)) {
    return false;
  }
  switch (rs::connection_keep_alive(
      RustHeaders(raw_headers_, parsed_))) {
    case 1:
      return true;
    case 2:
      return false;
    default:
      return http_version_ != HttpVersion(1, 0);
  }
}

bool HttpResponseHeaders::HasStrongValidators() const {
  return HttpUtil::HasStrongValidators(
      GetHttpVersion(), EnumerateHeader(nullptr, "etag"),
      EnumerateHeader(nullptr, "Last-Modified"),
      EnumerateHeader(nullptr, "Date"));
}

bool HttpResponseHeaders::HasValidators() const {
  return HttpUtil::HasValidators(GetHttpVersion(),
                                 EnumerateHeader(nullptr, "etag"),
                                 EnumerateHeader(nullptr, "Last-Modified"));
}

// From RFC 2616:
// Content-Length = "Content-Length" ":" 1*DIGIT
std::optional<base::ByteSize> HttpResponseHeaders::GetContentLength() const {
  std::optional<int64_t> result = GetInt64HeaderValue("content-length");
  if (result.has_value()) {
    // Despite the name, GetInt64HeaderValue() never returns a negative.
    return base::ByteSize(base::checked_cast<uint64_t>(result.value()));
  }
  return std::nullopt;
}

std::optional<int64_t> HttpResponseHeaders::GetInt64HeaderValue(
    std::string_view header) const {
  size_t iter = 0;
  std::optional<std::string_view> value = EnumerateHeader(&iter, header);
  if (!value) {
    return std::nullopt;
  }
  // Digits, optionally after a '-' (so "-0" is accepted), as
  // base::StringToInt64() parses them; never negative.
  const int64_t result = rs::parse_non_negative_int64(RustBytes(*value));
  if (result < 0) {
    return std::nullopt;
  }
  return result;
}

bool HttpResponseHeaders::GetContentRangeFor206(
    int64_t* first_byte_position,
    int64_t* last_byte_position,
    int64_t* instance_length) const {
  size_t iter = 0;
  std::optional<std::string_view> content_range =
      EnumerateHeader(&iter, kContentRange);
  if (!content_range) {
    *first_byte_position = *last_byte_position = *instance_length = -1;
    return false;
  }

  return HttpUtil::ParseContentRangeHeaderFor206(
      *content_range, first_byte_position, last_byte_position, instance_length);
}

base::DictValue HttpResponseHeaders::NetLogParams(
    NetLogCaptureMode capture_mode) const {
  base::DictValue dict;
  base::ListValue headers;
  headers.Append(NetLogStringValue(GetStatusLine()));
  size_t iterator = 0;
  std::string name;
  std::string value;
  while (EnumerateHeaderLines(&iterator, &name, &value)) {
    std::string log_value =
        ElideHeaderValueForNetLog(capture_mode, name, value);
    headers.Append(NetLogStringValue(base::StrCat({name, ": ", log_value})));
  }
  dict.Set("headers", std::move(headers));
  return dict;
}

bool HttpResponseHeaders::IsChunkEncoded() const {
  // Ignore spurious chunked responses from HTTP/1.0 servers and proxies.
  return GetHttpVersion() >= HttpVersion(1, 1) &&
         HasHeaderValue("Transfer-Encoding", "chunked");
}

bool HttpResponseHeaders::IsCookieResponseHeader(std::string_view name) {
  return rs::is_cookie_response_header(RustBytes(name));
}

void HttpResponseHeaders::WriteIntoTrace(perfetto::TracedValue context) const {
  perfetto::TracedDictionary dict = std::move(context).WriteDictionary();
  dict.Add("response_code", response_code_);

  auto headers = dict.AddArray("headers");
  for (const auto& parsed : parsed_) {
    auto header = headers.AppendDictionary();
    header.Add("name", header_name(parsed));
    header.Add("value", header_value(parsed));
  }
}

bool HttpResponseHeaders::StrictlyEquals(
    const HttpResponseHeaders& other) const {
  // This is used only for unit testing this class, so while the `raw_headers_`
  // values being equal should imply that `parsed_` are equal as well, assuming
  // there are no bugs, this method exists in part to detect for such bugs.
  return http_version_ == other.http_version_ &&
         response_code_ == other.response_code_ &&
         raw_headers_ == other.raw_headers_ && parsed_ == other.parsed_;
}

}  // namespace net
