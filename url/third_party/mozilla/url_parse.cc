/* Based on nsURLParsers.cc from Mozilla
 * -------------------------------------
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
 * Portions created by the Initial Developer are Copyright (C) 1998
 * the Initial Developer. All Rights Reserved.
 *
 * Contributor(s):
 *   Darin Fisher (original author)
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

#include "url/third_party/mozilla/url_parse.h"

#include <ostream>
#include <string_view>

#include "base/check_op.h"
#include "url/third_party/mozilla/url_parse_rust.rs.h"
#include "url/third_party/mozilla/url_parse_rust_callbacks.h"
#include "url/url_parse_internal.h"
#include "url/url_util.h"

// The parser itself, including the file: URL parser that was in
// url/url_parse_file.cc, is in Rust: url_parse_core.rs, through the cxx bridge
// in url_parse_rust.rs. This file keeps the C++ API, the methods of `Parsed`,
// and `IsAuthorityTerminator()`, which the canonicalizer calls per character.

namespace url {

namespace parse_rust {

bool IsStandardScheme8(rust::Slice<const uint8_t> scheme) {
  return IsStandard(std::string_view(
      reinterpret_cast<const char*>(scheme.data()), scheme.size()));
}

bool IsStandardScheme16(rust::Slice<const uint16_t> scheme) {
  return IsStandard(std::u16string_view(
      reinterpret_cast<const char16_t*>(scheme.data()), scheme.size()));
}

}  // namespace parse_rust

namespace {

// The bridge takes input as a pointer and a length (see `units()` in
// url_parse_rust.rs).
const uint8_t* Data(std::string_view s) {
  return reinterpret_cast<const uint8_t*>(s.data());
}

// char16_t and uint16_t have the same size, alignment and representation.
const uint16_t* Data(std::u16string_view s) {
  return reinterpret_cast<const uint16_t*>(s.data());
}

parse_rust::Comp ToRust(const Component& c) {
  return parse_rust::Comp{c.begin, c.len};
}

Component FromRust(parse_rust::Comp c) {
  return Component(c.begin, c.len);
}

// Sets every field `ParseAfterSpecialScheme()` writes: all but the scheme
// and `has_opaque_path`.
void SetAfterScheme(const parse_rust::ParsedRs& in, Parsed* out) {
  out->username = FromRust(in.username);
  out->password = FromRust(in.password);
  out->host = FromRust(in.host);
  out->port = FromRust(in.port);
  out->path = FromRust(in.path);
  out->query = FromRust(in.query);
  out->ref = FromRust(in.ref_);
}

Parsed FromRust(const parse_rust::ParsedRs& in) {
  Parsed out;
  out.scheme = FromRust(in.scheme);
  SetAfterScheme(in, &out);
  out.has_opaque_path = in.has_opaque_path;
  return out;
}

Parsed FromRust(const parse_rust::FileSystemParsedRs& in) {
  Parsed out = FromRust(in.outer);
  if (in.has_inner) {
    out.set_inner_parsed(FromRust(in.inner));
  }
  return out;
}

bool SetScheme(const parse_rust::SchemeRs& in, Component* scheme) {
  if (in.found) {
    *scheme = FromRust(in.scheme);
  }
  return in.found;
}

void SetAuthority(const parse_rust::AuthorityRs& in,
                  Component* username,
                  Component* password,
                  Component* hostname,
                  Component* port_num) {
  *username = FromRust(in.username);
  *password = FromRust(in.password);
  *hostname = FromRust(in.host);
  *port_num = FromRust(in.port);
}

void SetPath(const parse_rust::PathRs& in,
             Component* filepath,
             Component* query,
             Component* ref) {
  *filepath = FromRust(in.path);
  *query = FromRust(in.query);
  *ref = FromRust(in.ref_);
}

bool SetQueryKeyValue(const parse_rust::QueryKeyValueRs& in,
                      Component* query,
                      Component* key,
                      Component* value) {
  if (in.found) {
    *query = FromRust(in.query);
    *key = FromRust(in.key);
    *value = FromRust(in.value);
  }
  return in.found;
}

}  // namespace

std::ostream& operator<<(std::ostream& os, const Parsed& parsed) {
  return os << "{ scheme: " << parsed.scheme
            << ", username: " << parsed.username
            << ", password: " << parsed.password << ", host: " << parsed.host
            << ", port: " << parsed.port << ", path: " << parsed.path
            << ", query: " << parsed.query << ", ref: " << parsed.ref
            << ", has_opaque_path: " << parsed.has_opaque_path << " }";
}

Component MakeRange(size_t begin, size_t end) {
  CHECK_LE(begin, end);
  return Component::Create(begin, end - begin);
}

COMPONENT_EXPORT(URL)
std::ostream& operator<<(std::ostream& os, const Component& component) {
  return os << '{' << component.begin << ", " << component.len << "}";
}

Parsed::Parsed() = default;

// This type is marked `CRUBIT_UNSAFE_BITWISE_RELOCATABLE`; see class
// header for invariants the copy constructor must follow.
Parsed::Parsed(const Parsed& other)
    : scheme(other.scheme),
      username(other.username),
      password(other.password),
      host(other.host),
      port(other.port),
      path(other.path),
      query(other.query),
      ref(other.ref),
      potentially_dangling_markup(other.potentially_dangling_markup),
      has_opaque_path(other.has_opaque_path) {
  if (other.inner_parsed_) {
    set_inner_parsed(*other.inner_parsed_);
  }
}

Parsed& Parsed::operator=(const Parsed& other) {
  if (this != &other) {
    scheme = other.scheme;
    username = other.username;
    password = other.password;
    host = other.host;
    port = other.port;
    path = other.path;
    query = other.query;
    ref = other.ref;
    potentially_dangling_markup = other.potentially_dangling_markup;
    has_opaque_path = other.has_opaque_path;
    if (other.inner_parsed_) {
      set_inner_parsed(*other.inner_parsed_);
    } else {
      clear_inner_parsed();
    }
  }
  return *this;
}

// This type is marked `CRUBIT_UNSAFE_BITWISE_RELOCATABLE`; see class
// header for invariants the destructor must follow.
Parsed::~Parsed() {
  delete inner_parsed_;
}

int Parsed::Length() const {
  if (ref.is_valid()) {
    return ref.end();
  }
  return CountCharactersBefore(REF, false);
}

int Parsed::CountCharactersBefore(ComponentType type,
                                  bool include_delimiter) const {
  if (type == SCHEME) {
    return scheme.begin;
  }

  // There will be some characters after the scheme like "://" and we don't
  // know how many. Search forwards for the next thing until we find one.
  int cur = 0;
  if (scheme.is_valid()) {
    cur = scheme.end() + 1;  // Advance over the ':' at the end of the scheme.
  }

  if (username.is_valid()) {
    if (type <= USERNAME) {
      return username.begin;
    }
    cur = username.end() + 1;  // Advance over the '@' or ':' at the end.
  }

  if (password.is_valid()) {
    if (type <= PASSWORD) {
      return password.begin;
    }
    cur = password.end() + 1;  // Advance over the '@' at the end.
  }

  if (host.is_valid()) {
    if (type <= HOST) {
      return host.begin;
    }
    cur = host.end();
  }

  if (port.is_valid()) {
    if (type < PORT || (type == PORT && include_delimiter)) {
      return port.begin - 1;  // Back over delimiter.
    }
    if (type == PORT) {
      return port.begin;  // Don't want delimiter counted.
    }
    cur = port.end();
  }

  if (path.is_valid()) {
    if (type <= PATH) {
      return path.begin;
    }
    cur = path.end();
  }

  if (query.is_valid()) {
    if (type < QUERY || (type == QUERY && include_delimiter)) {
      return query.begin - 1;  // Back over delimiter.
    }
    if (type == QUERY) {
      return query.begin;  // Don't want delimiter counted.
    }
    cur = query.end();
  }

  if (ref.is_valid()) {
    if (type == REF && !include_delimiter) {
      return ref.begin;  // Back over delimiter.
    }

    // When there is a ref and we get here, the component we wanted was before
    // this and not found, so we always know the beginning of the ref is right.
    return ref.begin - 1;  // Don't want delimiter counted.
  }

  return cur;
}

Component Parsed::GetContent() const {
  const int begin = CountCharactersBefore(USERNAME, false);
  const int len = Length() - begin;
  // For compatability with the standard URL parser, we treat no content as
  // -1, rather than having a length of 0 (we normally wouldn't care so
  // much for these non-standard URLs).
  return len ? Component(begin, len) : Component();
}

bool ExtractScheme(std::string_view url, Component* scheme) {
  return SetScheme(parse_rust::extract_scheme8(Data(url), url.size()), scheme);
}

bool ExtractScheme(std::u16string_view url, Component* scheme) {
  return SetScheme(parse_rust::extract_scheme16(Data(url), url.size()), scheme);
}

bool ExtractScheme(const char* url, int url_len, Component* scheme) {
  return ExtractScheme(std::string_view(url, url_len), scheme);
}

// This handles everything that may be an authority terminator.
//
// URL Standard:
// https://url.spec.whatwg.org/#authority-state
// >> 2. Otherwise, if one of the following is true:
// >>    - c is the EOF code point, U+002F (/), U+003F (?), or U+0023 (#)
// >>    - url is special and c is U+005C (\)
bool IsAuthorityTerminator(char16_t ch, ParserMode parser_mode) {
  if (parser_mode == ParserMode::kSpecialURL) {
    return IsSlashOrBackslash(ch) || ch == '?' || ch == '#';
  }
  return ch == '/' || ch == '?' || ch == '#';
}

void ExtractFileName(std::string_view url,
                     const Component& path,
                     Component* file_name) {
  *file_name = FromRust(
      parse_rust::extract_file_name8(Data(url), url.size(), ToRust(path)));
}

void ExtractFileName(std::u16string_view url,
                     const Component& path,
                     Component* file_name) {
  *file_name = FromRust(
      parse_rust::extract_file_name16(Data(url), url.size(), ToRust(path)));
}

bool ExtractQueryKeyValue(std::string_view url,
                          Component* query,
                          Component* key,
                          Component* value) {
  return SetQueryKeyValue(parse_rust::extract_query_key_value8(
                              Data(url), url.size(), ToRust(*query)),
                          query, key, value);
}

bool ExtractQueryKeyValue(std::u16string_view url,
                          Component* query,
                          Component* key,
                          Component* value) {
  return SetQueryKeyValue(parse_rust::extract_query_key_value16(
                              Data(url), url.size(), ToRust(*query)),
                          query, key, value);
}

void ParseAuthority(const char* spec,
                    const Component& auth,
                    Component* username,
                    Component* password,
                    Component* hostname,
                    Component* port_num) {
  size_t length = auth.is_valid() ? auth.end() : 0;
  ParseAuthority(std::string_view(spec, length), auth, ParserMode::kSpecialURL,
                 username, password, hostname, port_num);
}

void ParseAuthority(std::string_view spec,
                    const Component& auth,
                    ParserMode parser_mode,
                    Component* username,
                    Component* password,
                    Component* hostname,
                    Component* port_num) {
  DCHECK(auth.is_valid()) << "We should always get an authority";
  SetAuthority(
      parse_rust::parse_authority8(Data(spec), spec.size(), ToRust(auth),
                                   parser_mode == ParserMode::kSpecialURL),
      username, password, hostname, port_num);
}

void ParseAuthority(std::u16string_view spec,
                    const Component& auth,
                    ParserMode parser_mode,
                    Component* username,
                    Component* password,
                    Component* hostname,
                    Component* port_num) {
  DCHECK(auth.is_valid()) << "We should always get an authority";
  SetAuthority(
      parse_rust::parse_authority16(Data(spec), spec.size(), ToRust(auth),
                                    parser_mode == ParserMode::kSpecialURL),
      username, password, hostname, port_num);
}

int ParsePort(const char* url, const Component& port) {
  return port.is_empty()
             ? PORT_UNSPECIFIED
             : ParsePort(std::string_view(url, static_cast<size_t>(port.end())),
                         port);
}

int ParsePort(std::string_view url, const Component& port) {
  return parse_rust::parse_port8(Data(url), url.size(), ToRust(port));
}

int ParsePort(std::u16string_view url, const Component& port) {
  return parse_rust::parse_port16(Data(url), url.size(), ToRust(port));
}

Parsed ParseStandardUrl(std::string_view url) {
  return FromRust(parse_rust::parse_standard_url8(Data(url), url.size()));
}

Parsed ParseStandardUrl(std::u16string_view url) {
  return FromRust(parse_rust::parse_standard_url16(Data(url), url.size()));
}

void ParseStandardURL(const char* url, int url_len, Parsed* parsed) {
  CHECK_GE(url_len, 0);
  *parsed = ParseStandardUrl(std::string_view(url, url_len));
}

Parsed ParseNonSpecialUrl(std::string_view url) {
  return ParseNonSpecialUrlInternal(url, /*trim_path_end=*/true);
}

Parsed ParseNonSpecialUrl(std::u16string_view url) {
  return ParseNonSpecialUrlInternal(url, /*trim_path_end=*/true);
}

Parsed ParseNonSpecialUrlInternal(std::string_view url, bool trim_path_end) {
  return FromRust(
      parse_rust::parse_non_special_url8(Data(url), url.size(), trim_path_end));
}

Parsed ParseNonSpecialUrlInternal(std::u16string_view url, bool trim_path_end) {
  return FromRust(parse_rust::parse_non_special_url16(Data(url), url.size(),
                                                      trim_path_end));
}

Parsed ParsePathUrl(std::string_view url, bool trim_path_end) {
  return FromRust(
      parse_rust::parse_path_url8(Data(url), url.size(), trim_path_end));
}

Parsed ParsePathUrl(std::u16string_view url, bool trim_path_end) {
  return FromRust(
      parse_rust::parse_path_url16(Data(url), url.size(), trim_path_end));
}

void ParsePathURL(const char* url,
                  int url_len,
                  bool trim_path_end,
                  Parsed* parsed) {
  CHECK_GE(url_len, 0);
  *parsed = ParsePathUrl(std::string_view(url, url_len), trim_path_end);
}

Parsed ParseFileSystemUrl(std::string_view url) {
  return FromRust(parse_rust::parse_filesystem_url8(Data(url), url.size()));
}

Parsed ParseFileSystemUrl(std::u16string_view url) {
  return FromRust(parse_rust::parse_filesystem_url16(Data(url), url.size()));
}

Parsed ParseFileUrl(std::string_view url) {
  return FromRust(parse_rust::parse_file_url8(Data(url), url.size()));
}

Parsed ParseFileUrl(std::u16string_view url) {
  return FromRust(parse_rust::parse_file_url16(Data(url), url.size()));
}

Parsed ParseMailtoUrl(std::string_view url) {
  return FromRust(parse_rust::parse_mailto_url8(Data(url), url.size()));
}

Parsed ParseMailtoUrl(std::u16string_view url) {
  return FromRust(parse_rust::parse_mailto_url16(Data(url), url.size()));
}

void ParsePathInternal(std::string_view spec,
                       const Component& path,
                       Component* filepath,
                       Component* query,
                       Component* ref) {
  DCHECK(path.is_valid());
  SetPath(parse_rust::parse_path8(Data(spec), spec.size(), ToRust(path)),
          filepath, query, ref);
}

void ParsePathInternal(std::u16string_view spec,
                       const Component& path,
                       Component* filepath,
                       Component* query,
                       Component* ref) {
  DCHECK(path.is_valid());
  SetPath(parse_rust::parse_path16(Data(spec), spec.size(), ToRust(path)),
          filepath, query, ref);
}

// A negative `after_scheme` becomes a huge index, as it did when these took
// `size_t` internally.
void ParseAfterSpecialScheme(std::string_view spec,
                             int after_scheme,
                             Parsed* parsed) {
  SetAfterScheme(
      parse_rust::parse_after_special_scheme8(
          Data(spec), spec.size(), static_cast<size_t>(after_scheme)),
      parsed);
}

void ParseAfterSpecialScheme(std::u16string_view spec,
                             int after_scheme,
                             Parsed* parsed) {
  SetAfterScheme(
      parse_rust::parse_after_special_scheme16(
          Data(spec), spec.size(), static_cast<size_t>(after_scheme)),
      parsed);
}

void ParseAfterNonSpecialScheme(std::string_view spec,
                                int after_scheme,
                                Parsed* parsed) {
  parse_rust::ParsedRs out = parse_rust::parse_after_non_special_scheme8(
      Data(spec), spec.size(), static_cast<size_t>(after_scheme));
  SetAfterScheme(out, parsed);
  parsed->has_opaque_path = out.has_opaque_path;
}

void ParseAfterNonSpecialScheme(std::u16string_view spec,
                                int after_scheme,
                                Parsed* parsed) {
  parse_rust::ParsedRs out = parse_rust::parse_after_non_special_scheme16(
      Data(spec), spec.size(), static_cast<size_t>(after_scheme));
  SetAfterScheme(out, parsed);
  parsed->has_opaque_path = out.has_opaque_path;
}

}  // namespace url
