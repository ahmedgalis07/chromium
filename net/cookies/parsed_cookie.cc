// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Portions of this code based on Mozilla:
//   (netwerk/cookie/src/nsCookieService.cpp)
/* ***** BEGIN LICENSE BLOCK *****
 * Version: MPL 1.1/GPL 2.0/LGPL 2.1
 *
 * The contents of this file are subject to the Mozilla Public License Version
 * 1.1 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 * http://www.mozilla.org/MPL/
 *
 * Software distributed under the License is distributed on an "AS IS" basis,
 * WITHOUT WARRANTY OF ANY KIND, either express or implied. See the License
 * for the specific language governing rights and limitations under the
 * License.
 *
 * The Original Code is mozilla.org code.
 *
 * The Initial Developer of the Original Code is
 * Netscape Communications Corporation.
 * Portions created by the Initial Developer are Copyright (C) 2003
 * the Initial Developer. All Rights Reserved.
 *
 * Contributor(s):
 *   Daniel Witte (dwitte@stanford.edu)
 *   Michiel van Leeuwen (mvl@exedo.nl)
 *
 * Alternatively, the contents of this file may be used under the terms of
 * either the GNU General Public License Version 2 or later (the "GPL"), or
 * the GNU Lesser General Public License Version 2.1 or later (the "LGPL"),
 * in which case the provisions of the GPL or the LGPL are applicable instead
 * of those above. If you wish to allow use of your version of this file only
 * under the terms of either the GPL or the LGPL, and not to allow others to
 * use your version of this file under the terms of the MPL, indicate your
 * decision by deleting the provisions above and replace them with the notice
 * and other provisions required by the GPL or the LGPL. If you do not delete
 * the provisions above, a recipient may use your version of this file under
 * the terms of any one of the MPL, the GPL or the LGPL.
 *
 * ***** END LICENSE BLOCK ***** */

#include "net/cookies/parsed_cookie.h"

#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/check.h"
#include "base/check_op.h"
#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/notreached.h"
#include "net/cookies/cookie_constants.h"
#include "net/cookies/cookie_inclusion_status.h"
#include "net/cookies/parsed_cookie_rust.rs.h"
#include "third_party/rust/cxx/v1/cxx.h"

// The parsing and validation logic is implemented in Rust, in
// parsed_cookie_core.rs, and exposed through the cxx bridge in
// parsed_cookie_rust.rs. This file adapts it to the C++ API: Rust reports
// byte ranges into its input, and the strings that are kept are copied out
// here, once each.

namespace net {

namespace {

namespace ffi = cookie_parsing;

constexpr std::string_view kPathTokenName = "path";
constexpr std::string_view kDomainTokenName = "domain";
constexpr std::string_view kExpiresTokenName = "expires";
constexpr std::string_view kMaxAgeTokenName = "max-age";
constexpr std::string_view kSecureTokenName = "secure";
constexpr std::string_view kHttpOnlyTokenName = "httponly";
constexpr std::string_view kSameSiteTokenName = "samesite";
constexpr std::string_view kPriorityTokenName = "priority";
constexpr std::string_view kPartitionedTokenName = "partitioned";

static_assert(ParsedCookie::kMaxCookieNamePlusValueSize == 4096,
              "Keep in sync with MAX_NAME_PLUS_VALUE_SIZE in "
              "parsed_cookie_core.rs");
static_assert(ParsedCookie::kMaxCookieAttributeValueSize == 1024,
              "Keep in sync with MAX_ATTRIBUTE_VALUE_SIZE in "
              "parsed_cookie_core.rs");

// Cookie lines rarely have more pairs than this, so parsing them needs no
// heap allocation beyond the strings that are kept. Lines with more are
// parsed twice.
constexpr size_t kInlinePairs = 8;

rust::Slice<const uint8_t> ToRustSlice(std::string_view text) {
  return base::SpanToRustSlice(base::as_byte_span(text));
}

std::string_view SubView(std::string_view text, size_t start, size_t end) {
  return text.substr(start, end - start);
}

void AddExclusion(ffi::Exclusion exclusion, CookieInclusionStatus& status) {
  using Reason = CookieInclusionStatus::ExclusionReason;
  switch (exclusion) {
    case ffi::Exclusion::NoExclusion:
      return;
    case ffi::Exclusion::DisallowedCharacter:
      status.AddExclusionReason(Reason::EXCLUDE_DISALLOWED_CHARACTER);
      return;
    case ffi::Exclusion::NoCookieContent:
      status.AddExclusionReason(Reason::EXCLUDE_NO_COOKIE_CONTENT);
      return;
    case ffi::Exclusion::NameValuePairExceedsMaxSize:
      status.AddExclusionReason(
          Reason::EXCLUDE_NAME_VALUE_PAIR_EXCEEDS_MAX_SIZE);
      return;
  }
  NOTREACHED();
}

std::optional<NamelessCookieLineParseType> ToNamelessType(
    ffi::NamelessType type) {
  switch (type) {
    case ffi::NamelessType::Unset:
      return std::nullopt;
    case ffi::NamelessType::BareToken:
      return NamelessCookieLineParseType::kBareToken;
    case ffi::NamelessType::BareTokenMatchingAttributeName:
      return NamelessCookieLineParseType::kBareTokenMatchingAttributeName;
    case ffi::NamelessType::EqualsPrecedingToken:
      return NamelessCookieLineParseType::kEqualsPrecedingToken;
    case ffi::NamelessType::NamelessWithAmbiguousValue:
      return NamelessCookieLineParseType::kNamelessWithAmbiguousValue;
  }
  NOTREACHED();
}

}  // namespace

ParsedCookie::ParsedCookie(std::string_view cookie_line,
                           CookieInclusionStatus* status_out) {
  // Put a pointer on the stack so the rest of the function can assign to it if
  // the default nullptr is passed in.
  CookieInclusionStatus blank_status;
  if (status_out == nullptr) {
    status_out = &blank_status;
  }
  *status_out = CookieInclusionStatus();

  const rust::Slice<const uint8_t> line = ToRustSlice(cookie_line);
  std::array<ffi::PairSpan, kInlinePairs> inline_spans;
  rust::Slice<ffi::PairSpan> spans(inline_spans.data(), inline_spans.size());
  ffi::ParseOutcome outcome = ffi::parse_cookie_line(line, spans);
  std::vector<ffi::PairSpan> heap_spans;
  if (outcome.exclusion == ffi::Exclusion::NoExclusion &&
      outcome.num_pairs > spans.size()) {
    heap_spans.resize(outcome.num_pairs);
    spans = rust::Slice<ffi::PairSpan>(heap_spans.data(), heap_spans.size());
    outcome = ffi::parse_cookie_line(line, spans);
  }

  if (outcome.attribute_value_too_large) {
    status_out->AddWarningReason(CookieInclusionStatus::WarningReason::
                                     WARN_ATTRIBUTE_VALUE_EXCEEDS_MAX_SIZE);
  }
  nameless_parse_type_ = ToNamelessType(outcome.nameless_type);

  if (outcome.exclusion != ffi::Exclusion::NoExclusion) {
    AddExclusion(outcome.exclusion, *status_out);
    // Status should indicate exclusion if the resulting ParsedCookie is
    // invalid.
    CHECK(!status_out->IsInclude());
    return;
  }

  CHECK_GT(outcome.num_pairs, 0u);
  pairs_.reserve(outcome.num_pairs);
  for (size_t i = 0; i < outcome.num_pairs; ++i) {
    const ffi::PairSpan& span = spans[i];
    auto& [name, value] = pairs_.emplace_back(
        SubView(cookie_line, span.name_start, span.name_end),
        SubView(cookie_line, span.value_start, span.value_end));
    if (i == 0) {
      continue;
    }
    // From RFC2109: "Attributes (names) (attr) are case-insensitive."
    base::span<uint8_t> name_bytes = base::as_writable_byte_span(name);
    ffi::ascii_lowercase_in_place(
        rust::Slice<uint8_t>(name_bytes.data(), name_bytes.size()));
    if (span.attribute < kNumAttributes) {
      attribute_index_[span.attribute] = i;
    }
  }
}

ParsedCookie::~ParsedCookie() = default;

bool ParsedCookie::IsValid() const {
  return !pairs_.empty();
}

std::pair<CookieSameSite, CookieSameSiteString> ParsedCookie::SameSite() const {
  if (attribute_index_[kSameSite] != 0) {
    return StringToCookieSameSite(pairs_[attribute_index_[kSameSite]].second);
  }
  return {CookieSameSite::UNSPECIFIED, CookieSameSiteString::kUnspecified};
}

CookiePriority ParsedCookie::Priority() const {
  return (attribute_index_[kPriority] == 0)
             ? COOKIE_PRIORITY_DEFAULT
             : StringToCookiePriority(
                   pairs_[attribute_index_[kPriority]].second);
}

bool ParsedCookie::SetName(std::string_view name) {
  const std::string_view value =
      pairs_.empty() ? std::string_view() : pairs_[0].second;

  // Ensure there are no invalid characters in `name`. This should be done
  // before calling ParseTokenString because we want terminating characters
  // ('\r', '\n', and '\0') and '=' in `name` to cause a rejection instead of
  // truncation.
  // TODO(crbug.com/40191620) Once we change logic more broadly to reject
  // cookies containing these characters, we should be able to simplify this
  // logic since IsValidCookieNameValuePair() also calls IsValidCookieName().
  // Also, this check will currently fail if `name` has a tab character in the
  // leading or trailing whitespace, which is inconsistent with what happens
  // when parsing a cookie line in the constructor (but the old logic for
  // SetName() behaved this way as well).
  if (!IsValidCookieName(name)) {
    return false;
  }

  // Use the same whitespace trimming code as the constructor.
  const std::string_view parsed_name = ParseTokenString(name);

  if (!IsValidCookieNameValuePair(parsed_name, value)) {
    return false;
  }

  if (pairs_.empty()) {
    pairs_.emplace_back("", "");
  }
  pairs_[0].first = parsed_name;

  return true;
}

bool ParsedCookie::SetValue(std::string_view value) {
  const std::string_view name =
      pairs_.empty() ? std::string_view() : pairs_[0].first;

  // Ensure there are no invalid characters in `value`. This should be done
  // before calling ParseValueString because we want terminating characters
  // ('\r', '\n', and '\0') in `value` to cause a rejection instead of
  // truncation.
  // TODO(crbug.com/40191620) Once we change logic more broadly to reject
  // cookies containing these characters, we should be able to simplify this
  // logic since IsValidCookieNameValuePair() also calls IsValidCookieValue().
  // Also, this check will currently fail if `value` has a tab character in
  // the leading or trailing whitespace, which is inconsistent with what
  // happens when parsing a cookie line in the constructor (but the old logic
  // for SetValue() behaved this way as well).
  if (!IsValidCookieValue(value)) {
    return false;
  }

  // Use the same whitespace trimming code as the constructor.
  std::string_view parsed_value = ParseValueString(value);

  if (!IsValidCookieNameValuePair(name, parsed_value)) {
    return false;
  }
  if (pairs_.empty()) {
    pairs_.emplace_back("", "");
  }
  pairs_[0].second = parsed_value;

  return true;
}

bool ParsedCookie::SetPath(std::string_view path) {
  return SetString(kPath, kPathTokenName, path);
}

bool ParsedCookie::SetDomain(std::string_view domain) {
  return SetString(kDomain, kDomainTokenName, domain);
}

bool ParsedCookie::SetExpires(std::string_view expires) {
  return SetString(kExpires, kExpiresTokenName, expires);
}

bool ParsedCookie::SetMaxAge(std::string_view maxage) {
  return SetString(kMaxAge, kMaxAgeTokenName, maxage);
}

bool ParsedCookie::SetIsSecure(bool is_secure) {
  return SetBool(kSecure, kSecureTokenName, is_secure);
}

bool ParsedCookie::SetIsHttpOnly(bool is_http_only) {
  return SetBool(kHttpOnly, kHttpOnlyTokenName, is_http_only);
}

bool ParsedCookie::SetSameSite(std::string_view same_site) {
  return SetString(kSameSite, kSameSiteTokenName, same_site);
}

bool ParsedCookie::SetPriority(std::string_view priority) {
  return SetString(kPriority, kPriorityTokenName, priority);
}

bool ParsedCookie::SetIsPartitioned(bool is_partitioned) {
  return SetBool(kPartitioned, kPartitionedTokenName, is_partitioned);
}

std::string ParsedCookie::ToCookieLine() const {
  // We should always print the value of the first pair (see
  // crbug.com/977619). After it, attributes that are flags have no value.
  auto has_value = [&](size_t i) {
    const std::string& name = pairs_[i].first;
    return i == 0 || (name != kSecureTokenName && name != kHttpOnlyTokenName &&
                      name != kPartitionedTokenName);
  };
  // Size the output exactly, so that it is allocated once.
  size_t size = 0;
  for (size_t i = 0; i < pairs_.size(); ++i) {
    size += (i ? 2 : 0) + pairs_[i].first.size() +
            (has_value(i) ? 1 + pairs_[i].second.size() : 0);
  }
  std::string out;
  out.reserve(size);
  for (size_t i = 0; i < pairs_.size(); ++i) {
    // Like before, the separator is left out while the output is empty, which
    // only happens after a first pair with an empty name and value.
    if (!out.empty()) {
      out.append("; ");
    }
    out.append(pairs_[i].first);
    if (has_value(i)) {
      out.append("=");
      out.append(pairs_[i].second);
    }
  }
  return out;
}

// static
std::string_view::iterator ParsedCookie::FindFirstTerminator(
    std::string_view s) {
  return s.begin() + ffi::find_first_terminator(ToRustSlice(s));
}

// static
bool ParsedCookie::ParseToken(std::string_view::iterator* it,
                              const std::string_view::iterator& end,
                              std::string_view::iterator* token_start,
                              std::string_view::iterator* token_end) {
  DCHECK(it && token_start && token_end);
  const std::string_view::iterator begin = *it;
  const ffi::ParsedRange token =
      ffi::parse_token(ToRustSlice(std::string_view(begin, end)));
  if (!token.found) {
    *it = end;
    return false;  // No token, whitespace or empty.
  }
  *token_start = begin + token.start;
  *token_end = begin + token.end;
  *it = begin + token.next;
  return true;
}

// static
void ParsedCookie::ParseValue(std::string_view::iterator* it,
                              const std::string_view::iterator& end,
                              std::string_view::iterator* value_start,
                              std::string_view::iterator* value_end) {
  DCHECK(it && value_start && value_end);
  const std::string_view::iterator begin = *it;
  const ffi::ParsedRange value =
      ffi::parse_value(ToRustSlice(std::string_view(begin, end)));
  *value_start = begin + value.start;
  *value_end = begin + value.end;
  *it = begin + value.next;
}

// static
std::string_view ParsedCookie::ParseTokenString(std::string_view token) {
  const ffi::ParsedRange r = ffi::parse_token_string(ToRustSlice(token));
  return SubView(token, r.start, r.end);
}

// static
std::string_view ParsedCookie::ParseValueString(std::string_view value) {
  const ffi::ParsedRange r = ffi::parse_value_string(ToRustSlice(value));
  return SubView(value, r.start, r.end);
}

// static
bool ParsedCookie::ValueMatchesParsedValue(std::string_view value) {
  // ParseValueString() returns a substring of `value`. If `value` can be
  // fully parsed the result will have the same length as `value`.
  return ParseValueString(value).length() == value.length();
}

// static
bool ParsedCookie::IsValidCookieName(std::string_view name) {
  // See is_valid_cookie_name() in parsed_cookie_core.rs for the grammar.
  return ffi::is_valid_cookie_name(ToRustSlice(name));
}

// static
bool ParsedCookie::IsValidCookieValue(std::string_view value) {
  // See is_valid_cookie_value() in parsed_cookie_core.rs for the grammar.
  return ffi::is_valid_cookie_value(ToRustSlice(value));
}

// static
bool ParsedCookie::CookieAttributeValueHasValidCharSet(std::string_view value) {
  // A cookie attribute value has the same character set restrictions as cookie
  // values, so re-use the validation function for that.
  return IsValidCookieValue(value);
}

// static
bool ParsedCookie::CookieAttributeValueHasValidSize(std::string_view value) {
  return (value.size() <= kMaxCookieAttributeValueSize);
}

// static
bool ParsedCookie::IsValidCookieNameValuePair(
    std::string_view name,
    std::string_view value,
    CookieInclusionStatus* status_out) {
  const ffi::Exclusion exclusion =
      ffi::validate_name_value_pair(ToRustSlice(name), ToRustSlice(value));
  if (exclusion == ffi::Exclusion::NoExclusion) {
    return true;
  }
  if (status_out != nullptr) {
    AddExclusion(exclusion, *status_out);
  }
  return false;
}

bool ParsedCookie::ForEachAttribute(
    base::FunctionRef<bool(std::string_view, std::string_view)> functor) const {
  // The first element in `pairs_` is the name and value, so skip that one.
  for (const auto& [attribute, value] : base::span(pairs_).subspan(1u)) {
    if (!functor(attribute, value)) {
      return false;
    }
  }

  return true;
}

bool ParsedCookie::SetString(AttributeIndex attribute,
                             std::string_view key,
                             std::string_view untrusted_value) {
  // This function should do equivalent input validation to the
  // constructor. Otherwise, the Set* functions can put this ParsedCookie in a
  // state where parsing the output of ToCookieLine() produces a different
  // ParsedCookie.
  //
  // Without input validation, invoking pc.SetPath(" baz ") would result in
  // pc.ToCookieLine() == "path= baz ". Parsing the "path= baz " string would
  // produce a cookie with "path" attribute equal to "baz" (no spaces). We
  // should not produce cookie lines that parse to different key/value pairs!

  // Inputs containing invalid characters or attribute value strings that are
  // too large should be ignored. Note that we check the attribute value size
  // after removing leading and trailing whitespace.
  if (!CookieAttributeValueHasValidCharSet(untrusted_value)) {
    return false;
  }

  // Use the same whitespace trimming code as the constructor.
  std::string_view parsed_value = ParseValueString(untrusted_value);

  if (!CookieAttributeValueHasValidSize(parsed_value)) {
    return false;
  }

  if (parsed_value.empty()) {
    ClearAttributePair(attribute_index_[attribute]);
    return true;
  } else {
    return SetAttributePair(attribute, key, parsed_value);
  }
}

bool ParsedCookie::SetBool(AttributeIndex attribute,
                           std::string_view key,
                           bool value) {
  if (!value) {
    ClearAttributePair(attribute_index_[attribute]);
    return true;
  } else {
    return SetAttributePair(attribute, key, std::string_view());
  }
}

bool ParsedCookie::SetAttributePair(AttributeIndex attribute,
                                    std::string_view key,
                                    std::string_view value) {
  // `key` is always one of the k*TokenName constants above, all of which are
  // valid tokens, so unlike before it is not checked at runtime.
  if (!IsValid()) {
    return false;
  }
  size_t& index = attribute_index_[attribute];
  if (index) {
    pairs_[index].second = value;
  } else {
    pairs_.emplace_back(key, value);
    index = pairs_.size() - 1;
  }
  return true;
}

void ParsedCookie::ClearAttributePair(size_t index) {
  // The first pair (name/value of cookie at pairs_[0]) cannot be cleared.
  // Cookie attributes that don't have a value at the moment, are
  // represented with an index being equal to 0.
  if (index == 0) {
    return;
  }

  ffi::remove_attribute_index(
      rust::Slice<size_t>(attribute_index_.data(), attribute_index_.size()),
      index);
  pairs_.erase(pairs_.begin() + index);
}

}  // namespace net
