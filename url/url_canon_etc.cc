// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Canonicalizers for random bits that aren't big enough for their own files.
//
// The work is done in Rust (url_canon_core.rs); this file adapts it to the
// C++ API.

#include <optional>
#include <string_view>

#include "url/third_party/mozilla/url_parse.h"
#include "url/url_canon.h"
#include "url/url_canon_internal.h"
#include "url/url_canon_rust.rs.h"
#include "url/url_canon_rust_support.h"

namespace url {

namespace {

template <typename CHAR>
std::basic_string_view<CHAR> DoRemoveUrlWhitespace(
    std::basic_string_view<CHAR> input,
    CanonOutputT<CHAR>* buffer,
    bool* potentially_dangling_markup) {
  // Removing characters never makes the input longer.
  const size_t begin = buffer->length();
  buffer->ReserveSizeIfNeeded(begin + input.size());
  base::span<CHAR> tail = buffer->Span().subspan(begin);
  canon_rust::WhitespaceResult result;
  if constexpr (sizeof(CHAR) == 1) {
    result = canon_rust::whitespace8(
        canon_rust::ToRust(input),
        rust::Slice<uint8_t>(reinterpret_cast<uint8_t*>(tail.data()),
                             tail.size()));
  } else {
    result = canon_rust::whitespace16(
        canon_rust::ToRust(input),
        rust::Slice<uint16_t>(reinterpret_cast<uint16_t*>(tail.data()),
                              tail.size()));
  }
  switch (result.kind) {
    case 0:
      // Fast path: no tabs or newlines, so there is nothing to remove.
      return input;
    case 1:
      // Leading whitespace is trimmed from "data:" URLs, but the rest is kept
      // because its tabs and newlines may be part of the data.
      return input.substr(result.value);
    default:
      if (potentially_dangling_markup && result.potentially_dangling_markup) {
        *potentially_dangling_markup = true;
      }
      buffer->set_length(begin + result.value);
      return buffer->view();
  }
}

template <typename CHAR>
bool DoScheme(std::optional<std::basic_string_view<CHAR>> input,
              CanonOutput* output,
              Component* out_scheme) {
  const std::basic_string_view<CHAR> scheme =
      input.value_or(std::basic_string_view<CHAR>());
  const auto rust_input = canon_rust::ToRust(scheme);
  out_scheme->begin = output->length();
  bool success = true;
  // The output is the scheme and a ':'.
  const size_t written = canon_rust::AppendWithRust(
      *output, scheme.size() + 1, [&](rust::Slice<uint8_t> out) {
        canon_rust::CanonResult result;
        if constexpr (sizeof(CHAR) == 1) {
          result = canon_rust::scheme8(rust_input, out);
        } else {
          result = canon_rust::scheme16(rust_input, out);
        }
        success = result.success;
        return result.len;
      });
  out_scheme->len = written - 1;
  return success;
}

// The username and password are escaped with the USERINFO character set.
//
// The canonical userinfo is "user:pass@", or "user@" without a password; with
// neither, it is empty.
template <typename CHAR>
bool DoUserInfo(std::optional<std::basic_string_view<CHAR>> username,
                std::optional<std::basic_string_view<CHAR>> password,
                CanonOutput* output,
                Component* out_username,
                Component* out_password) {
  if ((!username.has_value() || username->empty()) &&
      (!password.has_value() || password->empty())) {
    // Common case: no user info. We strip empty username/passwords.
    *out_username = Component();
    *out_password = Component();
    return true;
  }

  // Write the username.
  out_username->begin = output->length();
  if (username.has_value() && !username->empty()) {
    AppendStringOfType(username.value(), CHAR_USERINFO, output);
  }
  out_username->len = output->length() - out_username->begin;

  // When there is an empty password, we strip it.
  if (password.has_value() && !password->empty()) {
    output->push_back(':');
    out_password->begin = output->length();
    AppendStringOfType(password.value(), CHAR_USERINFO, output);
    out_password->len = output->length() - out_password->begin;
  } else {
    *out_password = Component();
  }

  output->push_back('@');
  return true;
}

// This function will prepend the colon if there will be a port.
template <typename CHAR>
bool DoPort(std::optional<std::basic_string_view<CHAR>> port_view,
            int default_port_for_scheme,
            CanonOutput* output,
            Component* out_port) {
  if (!port_view) {
    *out_port = Component();
    return true;  // Leave port empty.
  }
  const auto rust_input = canon_rust::ToRust(*port_view);
  canon_rust::PortResult result;
  canon_rust::AppendWithRust(
      *output, port_view->size() + 1, [&](rust::Slice<uint8_t> out) {
        if constexpr (sizeof(CHAR) == 1) {
          result = canon_rust::port8(rust_input, default_port_for_scheme, out);
        } else {
          result = canon_rust::port16(rust_input, default_port_for_scheme, out);
        }
        return result.len;
      });
  if (!result.written) {
    *out_port = Component();
  } else {
    // Skip the ':'.
    *out_port = Component(output->length() - result.len + 1, result.len - 1);
  }
  return result.success;
}

template <typename CHAR>
void DoCanonicalizeRef(std::optional<std::basic_string_view<CHAR>> input,
                       CanonOutput* output,
                       Component* out_ref) {
  if (!input.has_value()) {
    // Common case of no ref.
    *out_ref = Component();
    return;
  }

  // Put the ref separator. Note that we write it even if the ref is empty.
  output->push_back('#');
  out_ref->begin = output->length();
  const auto rust_input = canon_rust::ToRust(*input);
  canon_rust::AppendWithRust(*output, input->size(),
                             [&](rust::Slice<uint8_t> out) {
                               if constexpr (sizeof(CHAR) == 1) {
                                 return canon_rust::ref8(rust_input, out);
                               } else {
                                 return canon_rust::ref16(rust_input, out);
                               }
                             });
  out_ref->len = output->length() - out_ref->begin;
}

}  // namespace

std::string_view RemoveUrlWhitespace(std::string_view input,
                                     CanonOutputT<char>* buffer,
                                     bool* potentially_dangling_markup) {
  return DoRemoveUrlWhitespace(input, buffer, potentially_dangling_markup);
}

std::u16string_view RemoveUrlWhitespace(std::u16string_view input,
                                        CanonOutputT<char16_t>* buffer,
                                        bool* potentially_dangling_markup) {
  return DoRemoveUrlWhitespace(input, buffer, potentially_dangling_markup);
}

char CanonicalSchemeChar(char16_t ch) {
  // Scheme characters are ASCII letters (lowercased), digits, '+', '-' and
  // '.'. Everything else, including all non-ASCII, is invalid.
  if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' ||
      ch == '-' || ch == '.') {
    return static_cast<char>(ch);
  }
  if (ch >= 'A' && ch <= 'Z') {
    return static_cast<char>(ch - 'A' + 'a');
  }
  return 0;
}

bool CanonicalizeScheme(std::optional<std::string_view> input,
                        CanonOutput* output,
                        Component* out_scheme) {
  return DoScheme(input, output, out_scheme);
}

bool CanonicalizeScheme(std::optional<std::u16string_view> input,
                        CanonOutput* output,
                        Component* out_scheme) {
  return DoScheme(input, output, out_scheme);
}

bool CanonicalizeUserInfo(std::optional<std::string_view> username,
                          std::optional<std::string_view> password,
                          CanonOutput* output,
                          Component* out_username,
                          Component* out_password) {
  return DoUserInfo(username, password, output, out_username, out_password);
}

bool CanonicalizeUserInfo(std::optional<std::u16string_view> username,
                          std::optional<std::u16string_view> password,
                          CanonOutput* output,
                          Component* out_username,
                          Component* out_password) {
  return DoUserInfo(username, password, output, out_username, out_password);
}

bool CanonicalizePort(std::optional<std::string_view> port_view,
                      int default_port_for_scheme,
                      CanonOutput* output,
                      Component* out_port) {
  return DoPort(port_view, default_port_for_scheme, output, out_port);
}

bool CanonicalizePort(std::optional<std::u16string_view> port_view,
                      int default_port_for_scheme,
                      CanonOutput* output,
                      Component* out_port) {
  return DoPort(port_view, default_port_for_scheme, output, out_port);
}

void CanonicalizeRef(std::optional<std::string_view> input,
                     CanonOutput* output,
                     Component* out_ref) {
  DoCanonicalizeRef(input, output, out_ref);
}

void CanonicalizeRef(std::optional<std::u16string_view> input,
                     CanonOutput* output,
                     Component* out_ref) {
  DoCanonicalizeRef(input, output, out_ref);
}

}  // namespace url
