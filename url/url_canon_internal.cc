// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "url/url_canon_internal.h"

#include <stddef.h>

#include <string>

#include "base/strings/utf_string_conversion_utils.h"
#include "url/url_canon_rust.rs.h"
#include "url/url_canon_rust_support.h"

// The character-level helpers here (escaping by character type and UTF
// conversion) are implemented in Rust, in url_canon_core.rs.

namespace url {

namespace {

// Overrides one component, see the Replacements structure for
// what the various combionations of source pointer and component mean.
void DoOverrideComponent(std::string_view override_source,
                         const Component& override_component,
                         std::string_view* dest,
                         Component* dest_component) {
  if (override_source.data()) {
    *dest = override_source;
    *dest_component = override_component;
  }
}

// Similar to DoOverrideComponent except that it takes a UTF-16 input and does
// not actually set the output character pointer.
//
// The input is converted to UTF-8 at the end of the given buffer as a temporary
// holding place. The component identifying the portion of the buffer used in
// the |utf8_buffer| will be specified in |*dest_component|.
//
// This will not actually set any |dest| pointer like DoOverrideComponent
// does because all of the pointers will point into the |utf8_buffer|, which
// may get resized while we're overriding a subsequent component. Instead, the
// caller should use the beginning of the |utf8_buffer| as the string pointer
// for all components once all overrides have been prepared.
bool PrepareUtf16OverrideComponent(
    bool should_override,
    std::optional<std::u16string_view> override_source,
    CanonOutput* utf8_buffer,
    Component* dest_component) {
  bool success = true;

  if (should_override) {
    if (!override_source.has_value()) {
      // Non-"valid" component (means delete), so we need to preserve that.
      *dest_component = Component();
    } else {
      auto override_source_value = override_source.value();

      // Convert to UTF-8.
      dest_component->begin = utf8_buffer->length();
      success = ConvertUtf16ToUtf8(override_source_value, utf8_buffer);
      dest_component->len = utf8_buffer->length() - dest_component->begin;
    }
  }

  return success;
}

}  // namespace

const std::array<char, 8> kCharToHexLookup = {{
    0,         // 0x00 - 0x1f
    '0',       // 0x20 - 0x3f: digits 0 - 9 are 0x30 - 0x39
    'A' - 10,  // 0x40 - 0x5f: letters A - F are 0x41 - 0x46
    'a' - 10,  // 0x60 - 0x7f: letters a - f are 0x61 - 0x66
    0,         // 0x80 - 0x9F
    0,         // 0xA0 - 0xBF
    0,         // 0xC0 - 0xDF
    0,         // 0xE0 - 0xFF
}};

const base_icu::UChar32 kUnicodeReplacementCharacter = 0xfffd;

namespace {

template <typename CHAR>
void DoAppendStringOfType(std::basic_string_view<CHAR> source,
                          SharedCharTypes type,
                          CanonOutput* output) {
  const auto input = canon_rust::ToRust(source);
  const uint8_t char_type = static_cast<uint8_t>(type);
  canon_rust::AppendWithRust(
      *output, source.size(), [&](rust::Slice<uint8_t> out) {
        if constexpr (sizeof(CHAR) == 1) {
          return canon_rust::string_of_type8(input, char_type, out);
        } else {
          return canon_rust::string_of_type16(input, char_type, out);
        }
      });
}

template <typename CHAR>
void DoAppendInvalidNarrowString(std::basic_string_view<CHAR> input,
                                 CanonOutput* output) {
  const auto rust_input = canon_rust::ToRust(input);
  canon_rust::AppendWithRust(
      *output, input.size(), [&](rust::Slice<uint8_t> out) {
        if constexpr (sizeof(CHAR) == 1) {
          return canon_rust::invalid_narrow8(rust_input, out);
        } else {
          return canon_rust::invalid_narrow16(rust_input, out);
        }
      });
}

}  // namespace

void AppendStringOfType(std::string_view source,
                        SharedCharTypes type,
                        CanonOutput* output) {
  DoAppendStringOfType(source, type, output);
}

void AppendStringOfType(std::u16string_view source,
                        SharedCharTypes type,
                        CanonOutput* output) {
  DoAppendStringOfType(source, type, output);
}

bool ReadUtfCharLossy(std::string_view str,
                      size_t* begin,
                      base_icu::UChar32* code_point_out) {
  if (!base::ReadUnicodeCharacter(str, begin, code_point_out)) {
    *code_point_out = kUnicodeReplacementCharacter;
    return false;
  }
  return true;
}

bool ReadUtfCharLossy(std::u16string_view str,
                      size_t* begin,
                      base_icu::UChar32* code_point_out) {
  if (!base::ReadUnicodeCharacter(str, begin, code_point_out)) {
    *code_point_out = kUnicodeReplacementCharacter;
    return false;
  }
  return true;
}

void AppendInvalidNarrowString(std::string_view input, CanonOutput* output) {
  DoAppendInvalidNarrowString(input, output);
}

void AppendInvalidNarrowString(std::u16string_view input, CanonOutput* output) {
  DoAppendInvalidNarrowString(input, output);
}

bool ConvertUtf16ToUtf8(std::u16string_view input, CanonOutput* output) {
  bool success = true;
  canon_rust::AppendWithRust(
      *output, input.size(), [&](rust::Slice<uint8_t> out) {
        canon_rust::CanonResult result =
            canon_rust::utf16_to_utf8(canon_rust::ToRust(input), out);
        success = result.success;
        return result.len;
      });
  return success;
}

bool ConvertUtf8ToUtf16(std::string_view input,
                        CanonOutputT<char16_t>* output) {
  // Each UTF-16 code unit takes at least one byte of UTF-8.
  const size_t begin = output->length();
  output->ReserveSizeIfNeeded(begin + input.size());
  base::span<char16_t> tail = output->Span().subspan(begin);
  canon_rust::CanonResult result = canon_rust::utf8_to_utf16(
      canon_rust::ToRust(input),
      rust::Slice<uint16_t>(reinterpret_cast<uint16_t*>(tail.data()),
                            tail.size()));
  output->set_length(begin + result.len);
  return result.success;
}

void SetupOverrideComponents(const Replacements<char>& repl,
                             Replacements<char>& overridden) {
  // Get the source and parsed structures of the things we are replacing.
  const UrlComponentSource<char>& repl_source = repl.sources();
  const Parsed& repl_parsed = repl.components();
  UrlComponentSource<char>* source = &overridden.sources_;
  Parsed* parsed = &overridden.components_;

  DoOverrideComponent(repl_source.scheme, repl_parsed.scheme, &source->scheme,
                      &parsed->scheme);
  DoOverrideComponent(repl_source.username, repl_parsed.username,
                      &source->username, &parsed->username);
  DoOverrideComponent(repl_source.password, repl_parsed.password,
                      &source->password, &parsed->password);
  DoOverrideComponent(repl_source.host, repl_parsed.host, &source->host,
                      &parsed->host);
  DoOverrideComponent(repl_source.port, repl_parsed.port, &source->port,
                      &parsed->port);
  DoOverrideComponent(repl_source.path, repl_parsed.path, &source->path,
                      &parsed->path);
  DoOverrideComponent(repl_source.query, repl_parsed.query, &source->query,
                      &parsed->query);
  DoOverrideComponent(repl_source.ref, repl_parsed.ref, &source->ref,
                      &parsed->ref);
}

bool SetupUtf16OverrideComponents(const Replacements<char16_t>& repl,
                                  CanonOutput& utf8_buffer,
                                  Replacements<char>& overridden) {
  bool success = true;

  UrlComponentSource<char>* source = &overridden.sources_;
  Parsed* parsed = &overridden.components_;

  success &= PrepareUtf16OverrideComponent(repl.IsSchemeOverridden(),
                                           repl.MaybeScheme(), &utf8_buffer,
                                           &parsed->scheme);
  success &= PrepareUtf16OverrideComponent(repl.IsUsernameOverridden(),
                                           repl.MaybeUsername(), &utf8_buffer,
                                           &parsed->username);
  success &= PrepareUtf16OverrideComponent(repl.IsPasswordOverridden(),
                                           repl.MaybePassword(), &utf8_buffer,
                                           &parsed->password);
  success &= PrepareUtf16OverrideComponent(
      repl.IsHostOverridden(), repl.MaybeHost(), &utf8_buffer, &parsed->host);
  success &= PrepareUtf16OverrideComponent(
      repl.IsPortOverridden(), repl.MaybePort(), &utf8_buffer, &parsed->port);
  success &= PrepareUtf16OverrideComponent(
      repl.IsPathOverridden(), repl.MaybePath(), &utf8_buffer, &parsed->path);
  success &=
      PrepareUtf16OverrideComponent(repl.IsQueryOverridden(), repl.MaybeQuery(),
                                    &utf8_buffer, &parsed->query);
  success &= PrepareUtf16OverrideComponent(
      repl.IsRefOverridden(), repl.MaybeRef(), &utf8_buffer, &parsed->ref);

  // PrepareUTF16OverrideComponent will not have set the data pointer since the
  // buffer could be resized, invalidating the pointers. We set the data
  // pointers for affected components now that the buffer is finalized.
  if (repl.IsSchemeOverridden()) {
    source->scheme = utf8_buffer.view();
  }
  if (repl.IsUsernameOverridden()) {
    source->username = utf8_buffer.view();
  }
  if (repl.IsPasswordOverridden()) {
    source->password = utf8_buffer.view();
  }
  if (repl.IsHostOverridden()) {
    source->host = utf8_buffer.view();
  }
  if (repl.IsPortOverridden()) {
    source->port = utf8_buffer.view();
  }
  if (repl.IsPathOverridden()) {
    source->path = utf8_buffer.view();
  }
  if (repl.IsQueryOverridden()) {
    source->query = utf8_buffer.view();
  }
  if (repl.IsRefOverridden()) {
    source->ref = utf8_buffer.view();
  }

  return success;
}

}  // namespace url
