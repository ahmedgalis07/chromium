// Copyright 2020 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/strings/escape.h"

#include <algorithm>
#include <array>
#include <string_view>

#include "base/check_op.h"
#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/strings/escape_rust.rs.h"
#include "base/strings/utf_string_conversions.h"
#include "third_party/rust/cxx/v1/cxx.h"

namespace base {

// The escaping and unescaping logic is implemented in Rust, in
// escape_core.rs, and exposed through the cxx bridge in escape_rust.rs. This
// file adapts it to the public C++ API. C++ owns every allocation: each output
// is sized once (exactly, for escaping; to the input length, for unescaping,
// which never grows a string) and Rust fills it in place.

namespace {

rust::Slice<const uint8_t> ToRustSlice(std::string_view text) {
  return SpanToRustSlice(as_byte_span(text));
}

rust::Slice<uint8_t> ToWritableRustSlice(std::string& text) {
  span<uint8_t> bytes = as_writable_byte_span(text);
  return rust::Slice<uint8_t>(bytes);
}

rust::Slice<const uint16_t> ToRustSlice(std::u16string_view text) {
  // char16_t and uint16_t have the same size, alignment and representation.
  return rust::Slice<const uint16_t>(
      reinterpret_cast<const uint16_t*>(text.data()), text.size());
}

rust::Slice<uint16_t> ToWritableRustSlice(std::u16string& text) {
  return rust::Slice<uint16_t>(reinterpret_cast<uint16_t*>(text.data()),
                               text.size());
}

std::string Escape(std::string_view text,
                   internal::EscapeCharset charset,
                   bool use_plus = false) {
  const rust::Slice<const uint8_t> input = ToRustSlice(text);
  const size_t escaped_len = internal::escaped_len(input, charset, use_plus);
  // Escaping only ever grows the string, by 2 bytes per escaped byte. Unless
  // spaces are being turned into '+', the same length means no change.
  if (!use_plus && escaped_len == text.size()) {
    return std::string(text);
  }
  std::string escaped(escaped_len, '\0');
  const size_t written = internal::escape_into(input, charset, use_plus,
                                               ToWritableRustSlice(escaped));
  CHECK_EQ(written, escaped_len);
  return escaped;
}

template <typename CharT>
std::basic_string<CharT> EscapeForHTMLImpl(
    std::basic_string_view<CharT> input) {
  const auto rust_input = ToRustSlice(input);
  size_t escaped_len;
  if constexpr (sizeof(CharT) == 1) {
    escaped_len = internal::escaped_for_html_len(rust_input);
  } else {
    escaped_len = internal::escaped_for_html_len16(rust_input);
  }
  // Every replacement is longer than the character it replaces.
  if (escaped_len == input.size()) {
    return std::basic_string<CharT>(input);
  }
  std::basic_string<CharT> result(escaped_len, CharT(0));
  size_t written;
  if constexpr (sizeof(CharT) == 1) {
    written =
        internal::escape_for_html_into(rust_input, ToWritableRustSlice(result));
  } else {
    written = internal::escape_for_html_into16(rust_input,
                                               ToWritableRustSlice(result));
  }
  CHECK_EQ(written, escaped_len);
  return result;
}

// Unescapes |escaped_text| according to |rules|, returning the resulting
// string.  Fills in an |adjustments| parameter, if non-nullptr, so it reflects
// the alterations done to the string that are not one-character-to-one-
// character.  The resulting |adjustments| will always be sorted by increasing
// offset.
std::string UnescapeURLWithAdjustmentsImpl(
    std::string_view escaped_text,
    UnescapeRule::Type rules,
    OffsetAdjuster::Adjustments* adjustments) {
  if (adjustments) {
    adjustments->clear();
  }
  // Do not unescape anything, return the |escaped_text| text. Likewise if
  // there is nothing that could be unescaped.
  if (rules == UnescapeRule::NONE ||
      (escaped_text.find('%') == std::string_view::npos &&
       !(rules & UnescapeRule::REPLACE_PLUS_WITH_SPACE))) {
    return std::string(escaped_text);
  }

  std::string result(escaped_text.size(), '\0');
  size_t written;
  if (adjustments) {
    rust::Vec<internal::UnescapeAdjustment> rust_adjustments;
    written = internal::unescape_url_with_adjustments_into(
        ToRustSlice(escaped_text), rules, ToWritableRustSlice(result),
        rust_adjustments);
    adjustments->reserve(rust_adjustments.size());
    for (const internal::UnescapeAdjustment& adjustment : rust_adjustments) {
      adjustments->emplace_back(adjustment.original_offset,
                                adjustment.original_length,
                                adjustment.output_length);
    }
  } else {
    written = internal::unescape_url_into(ToRustSlice(escaped_text), rules,
                                          ToWritableRustSlice(result));
  }
  CHECK_LE(written, result.size());
  result.resize(written);
  return result;
}

}  // namespace

std::string EscapeAllExceptUnreserved(std::string_view text) {
  return Escape(text, internal::EscapeCharset::Unreserved);
}

std::string EscapeQueryParamValue(std::string_view text, bool use_plus) {
  return Escape(text, internal::EscapeCharset::Query, use_plus);
}

std::string EscapePath(std::string_view path) {
  return Escape(path, internal::EscapeCharset::Path);
}

#if BUILDFLAG(IS_APPLE)
std::string EscapeNSURLPrecursor(std::string_view precursor) {
  return Escape(precursor, internal::EscapeCharset::NSURL);
}
#endif  // BUILDFLAG(IS_APPLE)

std::string EscapeUrlEncodedData(std::string_view path, bool use_plus) {
  return Escape(path, internal::EscapeCharset::UrlEncoded, use_plus);
}

std::string EscapeNonASCIIAndPercent(std::string_view input) {
  return Escape(input, internal::EscapeCharset::NonASCIIAndPercent);
}

std::string EscapeNonASCII(std::string_view input) {
  return Escape(input, internal::EscapeCharset::NonASCII);
}

std::string EscapeExternalHandlerValue(std::string_view text) {
  return Escape(text, internal::EscapeCharset::ExternalHandler);
}

void AppendEscapedCharForHTML(char c, std::string* output) {
  const std::string_view input(&c, 1u);
  const size_t escaped_len = internal::escaped_for_html_len(ToRustSlice(input));
  const size_t old_size = output->size();
  output->resize(old_size + escaped_len);
  span<uint8_t> tail = as_writable_byte_span(*output).subspan(old_size);
  internal::escape_for_html_into(ToRustSlice(input),
                                 rust::Slice<uint8_t>(tail));
}

std::string EscapeForHTML(std::string_view input) {
  return EscapeForHTMLImpl(input);
}

std::u16string EscapeForHTML(std::u16string_view input) {
  return EscapeForHTMLImpl(input);
}

std::string UnescapeURLComponent(std::string_view escaped_text,
                                 UnescapeRule::Type rules) {
  return UnescapeURLWithAdjustmentsImpl(escaped_text, rules, nullptr);
}

std::u16string UnescapeAndDecodeUTF8URLComponentWithAdjustments(
    std::string_view text,
    UnescapeRule::Type rules,
    OffsetAdjuster::Adjustments* adjustments) {
  std::u16string result;
  OffsetAdjuster::Adjustments unescape_adjustments;
  std::string unescaped_url(
      UnescapeURLWithAdjustmentsImpl(text, rules, &unescape_adjustments));
  if (UTF8ToUTF16WithAdjustments(unescaped_url, &result, adjustments)) {
    // Character set looks like it's valid.
    if (adjustments) {
      OffsetAdjuster::MergeSequentialAdjustments(unescape_adjustments,
                                                 adjustments);
    }
    return result;
  }
  // Character set is not valid.  Return the escaped version.
  return UTF8ToUTF16WithAdjustments(text, adjustments);
}

std::string UnescapeBinaryURLComponent(std::string_view escaped_text,
                                       UnescapeRule::Type rules) {
  // Only NORMAL and REPLACE_PLUS_WITH_SPACE are supported.
  DCHECK(rules != UnescapeRule::NONE);
  DCHECK(!(rules &
           ~(UnescapeRule::NORMAL | UnescapeRule::REPLACE_PLUS_WITH_SPACE)));

  // If there are no '%' characters in the string, there will be nothing to
  // unescape, so we can take the fast path.
  if (escaped_text.find('%') == std::string_view::npos) {
    std::string unescaped_text(escaped_text);
    if (rules & UnescapeRule::REPLACE_PLUS_WITH_SPACE) {
      std::ranges::replace(unescaped_text, '+', ' ');
    }
    return unescaped_text;
  }

  // Unescaping never grows the string.
  std::string unescaped_text(escaped_text.size(), '\0');
  const size_t written = internal::unescape_binary_into(
      ToRustSlice(escaped_text), rules, ToWritableRustSlice(unescaped_text));
  CHECK_LE(written, unescaped_text.size());
  unescaped_text.resize(written);
  return unescaped_text;
}

bool UnescapeBinaryURLComponentSafe(std::string_view escaped_text,
                                    bool fail_on_path_separators,
                                    std::string* unescaped_text) {
  unescaped_text->clear();

  static constexpr auto kIllegalEncodedBytes = std::to_array<unsigned char>({
      // clang-format off
      '\x00', '\x01', '\x02', '\x03', '\x04', '\x05', '\x06', '\x07', '\x08',
      '\x09', '\x0a', '\x0b', '\x0c', '\x0d', '\x0e', '\x0f', '\x10', '\x11',
      '\x12', '\x13', '\x14', '\x15', '\x16', '\x17', '\x18', '\x19', '\x1a',
      '\x1b', '\x1c', '\x1d', '\x1e', '\x1f',
      // The last two are only illegal if `fail_on_path_separators` is true.
      '/', '\\',
      // clang-format on
  });
  span<const unsigned char> illegal_encoded_bytes(kIllegalEncodedBytes);
  if (!fail_on_path_separators) {
    illegal_encoded_bytes =
        illegal_encoded_bytes.first<std::size(kIllegalEncodedBytes) - 2>();
  }
  if (ContainsEncodedBytes(escaped_text, illegal_encoded_bytes)) {
    return false;
  }

  *unescaped_text = UnescapeBinaryURLComponent(escaped_text);
  return true;
}

bool ContainsEncodedBytes(std::string_view escaped_text,
                          span<const unsigned char> bytes) {
  return internal::contains_encoded_bytes(ToRustSlice(escaped_text),
                                          SpanToRustSlice(bytes));
}

std::u16string UnescapeForHTML(std::u16string_view input) {
  if (input.find(u'&') == std::u16string_view::npos) {
    return std::u16string(input);
  }
  // Unescaping never grows the string.
  std::u16string result(input.size(), u'\0');
  const size_t written = internal::unescape_for_html_into16(
      ToRustSlice(input), ToWritableRustSlice(result));
  CHECK_LE(written, result.size());
  result.resize(written);
  return result;
}

}  // namespace base
