// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Canonicalizer functions for working with and resolving relative URLs.
//
// Deciding whether a URL is relative, and resolving a relative path, query or
// ref, are done in Rust (url_util_core.rs). Resolving a URL with its own host
// or an absolute file path re-parses it with the C++ parsers, which stay here.

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <string_view>

#include "url/url_canon.h"
#include "url/url_canon_internal.h"
#include "url/url_canon_rust.rs.h"
#include "url/url_canon_rust_support.h"
#include "url/url_parse_internal.h"
#include "url/url_util.h"

namespace url {

namespace {

// Extra room for the output of resolution beyond the base and relative URL,
// for a slash, "/." or escapes.
constexpr size_t kResolveSlack = 16;

// The base URL's `Parsed` as the Rust side takes it.
canon_rust::ResolveBase ToRustBase(const Parsed& base_parsed,
                                   bool base_is_file) {
  return canon_rust::ResolveBase{
      .scheme = canon_rust::ToRust(base_parsed.scheme),
      .host = canon_rust::ToRust(base_parsed.host),
      .path = canon_rust::ToRust(base_parsed.path),
      .query = canon_rust::ToRust(base_parsed.query),
      .ref_ = canon_rust::ToRust(base_parsed.ref),
      .length = base_parsed.Length(),
      .before_path = base_parsed.CountCharactersBefore(Parsed::PATH, false),
      .has_inner_parsed = base_parsed.inner_parsed() != nullptr,
      .is_file = base_is_file,
  };
}

// See IsRelativeUrl in the header file for usage.
template <typename CHAR>
bool DoIsRelativeUrl(std::string_view base,
                     const Parsed& base_parsed,
                     std::basic_string_view<CHAR> input_url,
                     bool is_base_hierarchical,
                     bool* is_relative,
                     Component* relative_component) {
  canon_rust::RelativeResult result;
  if constexpr (sizeof(CHAR) == 1) {
    result = canon_rust::is_relative_url8(
        canon_rust::ToRust(base), canon_rust::ToRust(base_parsed.scheme),
        canon_rust::ToRust(input_url), is_base_hierarchical);
  } else {
    result = canon_rust::is_relative_url16(
        canon_rust::ToRust(base), canon_rust::ToRust(base_parsed.scheme),
        canon_rust::ToRust(input_url), is_base_hierarchical);
  }
  *is_relative = result.is_relative;
  if (result.is_relative) {
    *relative_component = canon_rust::FromRust(result.relative);
  }
  return result.ok;
}

// Resolves a relative URL that contains a host. Typically, these will
// be of the form "//www.google.com/foo/bar?baz#ref" and the only thing which
// should be kept from the original URL is the scheme.
template <typename CHAR>
bool DoResolveRelativeHost(std::string_view base_url,
                           const Parsed& base_parsed,
                           std::basic_string_view<CHAR> relative_url,
                           CharsetConverter* query_converter,
                           CanonOutput* output,
                           Parsed* out_parsed) {
  SchemeType scheme_type = SCHEME_WITH_HOST_PORT_AND_USER_INFORMATION;
  const bool is_standard_scheme = GetStandardSchemeType(
      base_parsed.scheme.MaybeAsViewOn(base_url), &scheme_type);

  // Parse the relative URL, just like we would for anything following a
  // scheme.
  Parsed relative_parsed;  // Everything but the scheme is valid.

  if (!is_standard_scheme) {
    ParseAfterNonSpecialScheme(relative_url, 0, &relative_parsed);
  } else {
    ParseAfterSpecialScheme(relative_url, 0, &relative_parsed);
  }

  // Now we can just use the replacement function to replace all the necessary
  // parts of the old URL with the new one.
  Replacements<CHAR> replacements;
  replacements.SetUsername(relative_url, relative_parsed.username);
  replacements.SetPassword(relative_url, relative_parsed.password);
  replacements.SetHost(relative_url, relative_parsed.host);
  replacements.SetPort(relative_url, relative_parsed.port);
  replacements.SetPath(relative_url, relative_parsed.path);
  replacements.SetQuery(relative_url, relative_parsed.query);
  replacements.SetRef(relative_url, relative_parsed.ref);

  // Length() does not include the old scheme, so make sure to add it from the
  // base URL.
  output->ReserveSizeIfNeeded(
      replacements.components().Length() +
      base_parsed.CountCharactersBefore(Parsed::USERNAME, false));
  if (!is_standard_scheme) {
    return ReplaceNonSpecialUrl(base_url, base_parsed, replacements,
                                query_converter, *output, *out_parsed);
  }

  return ReplaceStandardUrl(base_url, base_parsed, replacements, scheme_type,
                            query_converter, output, out_parsed);
}

// Resolves a relative URL that happens to be an absolute file path. Examples
// include: "//hostname/path", "/c:/foo", and "//hostname/c:/foo".
template <typename CharT>
bool DoResolveAbsoluteFile(std::basic_string_view<CharT> relative_url,
                           CharsetConverter* query_converter,
                           CanonOutput* output,
                           Parsed* out_parsed) {
  // Parse the file URL. The file URL parsing function uses the same logic
  // as we do for determining if the file is absolute, in which case it will
  // not bother to look for a scheme.
  return CanonicalizeFileUrl(relative_url, ParseFileUrl(relative_url),
                             query_converter, output, out_parsed);
}

// TODO(brettw) treat two slashes as root like Mozilla for FTP?
template <typename CHAR>
bool DoResolveRelativeUrl(std::string_view base_url,
                          const Parsed& base_parsed,
                          bool base_is_file,
                          std::basic_string_view<CHAR> relative_url,
                          const Component& relative_component,
                          CharsetConverter* query_converter,
                          CanonOutput* output,
                          Parsed* out_parsed) {
  // |base_parsed| is the starting point for our output. Since we may have
  // removed whitespace from |relative_url| before entering this method, we'll
  // carry over the |potentially_dangling_markup| flag.
  bool potentially_dangling_markup = out_parsed->potentially_dangling_markup;
  *out_parsed = base_parsed;
  if (potentially_dangling_markup)
    out_parsed->potentially_dangling_markup = true;

  // Rust copies what is kept of the base and resolves the path, query and
  // ref (see resolve_relative_url() in url_util_core.rs). The output is
  // usually about as long as the base plus the relative URL.
  const canon_rust::ResolveBase base = ToRustBase(base_parsed, base_is_file);
  const size_t out_offset = output->length();
  const auto rust_relative = canon_rust::ToRust(relative_url);
  const auto rust_component = canon_rust::ToRust(relative_component);
  const uint8_t features = canon_rust::PathFeatures();
  canon_rust::ResolveResult result;
  canon_rust::AppendWithRust(
      *output,
      base_url.size() +
          static_cast<size_t>(std::max(relative_component.len, 0)) +
          kResolveSlack,
      [&](rust::Slice<uint8_t> out) {
        if constexpr (sizeof(CHAR) == 1) {
          return canon_rust::resolve_relative_url8(
              canon_rust::ToRust(base_url), base, rust_relative, rust_component,
              query_converter != nullptr, features, out_offset, out, result);
        } else {
          return canon_rust::resolve_relative_url16(
              canon_rust::ToRust(base_url), base, rust_relative, rust_component,
              query_converter != nullptr, features, out_offset, out, result);
        }
      });

  // The cases that need the parsers and canonicalizers still in C++.
  if (result.action == canon_rust::kResolveAbsoluteFile) {
    return DoResolveAbsoluteFile(relative_component.AsViewOn(relative_url),
                                 query_converter, output, out_parsed);
  }
  if (result.action == canon_rust::kResolveRelativeHost) {
    return DoResolveRelativeHost(base_url, base_parsed,
                                 relative_component.AsViewOn(relative_url),
                                 query_converter, output, out_parsed);
  }

  if (result.set_path) {
    out_parsed->path = canon_rust::FromRust(result.path);
  }
  if (result.set_query) {
    out_parsed->query = canon_rust::FromRust(result.query);
  }
  if (result.set_ref) {
    out_parsed->ref = canon_rust::FromRust(result.ref_);
  }
  if (result.action == canon_rust::kResolveNeedsQueryAndRef) {
    // The query goes through the charset converter, which Rust can't call.
    // These can't fail.
    auto relative = relative_component.AsViewOn(relative_url);
    CanonicalizeQuery(
        canon_rust::FromRust(result.rel_query).MaybeAsViewOn(relative),
        query_converter, output, &out_parsed->query);
    CanonicalizeRef(
        canon_rust::FromRust(result.rel_ref).MaybeAsViewOn(relative), output,
        &out_parsed->ref);
  }
  return result.success;
}

}  // namespace

bool IsRelativeUrl(std::string_view base,
                   const Parsed& base_parsed,
                   std::string_view fragment,
                   bool is_base_hierarchical,
                   bool* is_relative,
                   Component* relative_component) {
  return DoIsRelativeUrl<char>(base, base_parsed, fragment,
                               is_base_hierarchical, is_relative,
                               relative_component);
}

bool IsRelativeUrl(std::string_view base,
                   const Parsed& base_parsed,
                   std::u16string_view fragment,
                   bool is_base_hierarchical,
                   bool* is_relative,
                   Component* relative_component) {
  return DoIsRelativeUrl<char16_t>(base, base_parsed, fragment,
                                   is_base_hierarchical, is_relative,
                                   relative_component);
}

bool ResolveRelativeUrl(std::string_view base_url,
                        const Parsed& base_parsed,
                        bool base_is_file,
                        std::string_view relative_url,
                        const Component& relative_component,
                        CharsetConverter* query_converter,
                        CanonOutput* output,
                        Parsed* out_parsed) {
  return DoResolveRelativeUrl<char>(base_url, base_parsed, base_is_file,
                                    relative_url, relative_component,
                                    query_converter, output, out_parsed);
}

bool ResolveRelativeUrl(std::string_view base_url,
                        const Parsed& base_parsed,
                        bool base_is_file,
                        std::u16string_view relative_url,
                        const Component& relative_component,
                        CharsetConverter* query_converter,
                        CanonOutput* output,
                        Parsed* out_parsed) {
  return DoResolveRelativeUrl<char16_t>(base_url, base_parsed, base_is_file,
                                        relative_url, relative_component,
                                        query_converter, output, out_parsed);
}

}  // namespace url
