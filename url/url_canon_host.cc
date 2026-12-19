// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <algorithm>
#include <string_view>

#include "base/check.h"
#include "url/url_canon.h"
#include "url/url_canon_internal.h"
#include "url/url_canon_rust.rs.h"
#include "url/url_canon_rust_host_info.h"
#include "url/url_canon_rust_support.h"

// Host canonicalization is implemented in Rust: see canonicalize_host() in
// url_canon_core.rs. Only the IDN step (url::IDNToASCII(), which uses ICU)
// stays in C++; Rust calls back into it through canon_rust::IdnToAscii().

namespace url {

namespace {

// Most hosts need no escaping.
constexpr size_t kHostSlack = 16;

template <typename CHAR>
bool DoHostSubstring(std::basic_string_view<CHAR> host, CanonOutput* output) {
  const auto input = canon_rust::ToRust(host);
  const uint8_t features = canon_rust::HostFeatures();
  bool success = true;
  canon_rust::AppendWithRust(
      *output, host.size() + kHostSlack, [&](rust::Slice<uint8_t> out) {
        canon_rust::CanonResult result;
        if constexpr (sizeof(CHAR) == 1) {
          result = canon_rust::host_substring8(input, features, out);
        } else {
          result = canon_rust::host_substring16(input, features, out);
        }
        success = result.success;
        return result.len;
      });
  return success;
}

template <typename CHAR>
void DoHost(std::basic_string_view<CHAR> spec,
            const Component& host,
            CanonMode canon_mode,
            CanonOutput& output,
            CanonHostInfo& host_info) {
  // URL Standard: https://url.spec.whatwg.org/#host-parsing
  const size_t output_begin = output.length();

  if (host.is_empty()) {
    // Empty hosts don't need anything.
    host_info.family = CanonHostInfo::NEUTRAL;
    // Carry over the valid empty host for non-special URLs.
    //
    // Component(0, 0) should be considered invalid here for historical reasons.
    //
    // TODO(crbug.com/40063064): Update the callers so that they don't pass
    // Component(0, 0) as an invalid `host`.
    if (host.begin != 0 && host.len == 0) {
      host_info.out_host = Component(output_begin, 0);
    } else {
      host_info.out_host = Component();
    }
    return;
  }

  const auto input = canon_rust::ToRust(host.AsViewOn(spec));
  const uint8_t mode = canon_rust::ToRust(canon_mode);
  const uint8_t features = canon_rust::HostFeatures();
  const canon_rust::HostInfo info_in =
      canon_rust::ToRust(host_info, output_begin);
  canon_rust::HostInfo info_out;
  canon_rust::AppendWithRust(
      output, input.size() + kHostSlack, [&](rust::Slice<uint8_t> out) {
        // Each attempt starts from the caller's `host_info`.
        info_out = info_in;
        if constexpr (sizeof(CHAR) == 1) {
          return canon_rust::host8(input, mode, features, out, info_out);
        } else {
          return canon_rust::host16(input, mode, features, out, info_out);
        }
      });
  canon_rust::FromRust(info_out, output_begin, host_info);
}

}  // namespace

bool CanonicalizeHost(std::string_view spec,
                      const Component& host,
                      CanonOutput* output,
                      Component* out_host) {
  DCHECK(output);
  DCHECK(out_host);
  return CanonicalizeSpecialHost(spec, host, *output, *out_host);
}

bool CanonicalizeHost(std::u16string_view spec,
                      const Component& host,
                      CanonOutput* output,
                      Component* out_host) {
  DCHECK(output);
  DCHECK(out_host);
  return CanonicalizeSpecialHost(spec, host, *output, *out_host);
}

bool CanonicalizeSpecialHost(std::string_view spec,
                             const Component& host,
                             CanonOutput& output,
                             Component& out_host) {
  CanonHostInfo host_info;
  DoHost(spec, host, CanonMode::kSpecialURL, output, host_info);
  out_host = host_info.out_host;
  return (host_info.family != CanonHostInfo::BROKEN);
}

bool CanonicalizeSpecialHost(std::u16string_view spec,
                             const Component& host,
                             CanonOutput& output,
                             Component& out_host) {
  CanonHostInfo host_info;
  DoHost(spec, host, CanonMode::kSpecialURL, output, host_info);
  out_host = host_info.out_host;
  return (host_info.family != CanonHostInfo::BROKEN);
}

bool CanonicalizeFileHost(std::string_view spec,
                          const Component& host,
                          CanonOutput& output,
                          Component& out_host) {
  CanonHostInfo host_info;
  DoHost(spec, host, CanonMode::kFileURL, output, host_info);
  out_host = host_info.out_host;
  return (host_info.family != CanonHostInfo::BROKEN);
}

bool CanonicalizeFileHost(std::u16string_view spec,
                          const Component& host,
                          CanonOutput& output,
                          Component& out_host) {
  CanonHostInfo host_info;
  DoHost(spec, host, CanonMode::kFileURL, output, host_info);
  out_host = host_info.out_host;
  return (host_info.family != CanonHostInfo::BROKEN);
}

bool CanonicalizeNonSpecialHost(std::string_view spec,
                                const Component& host,
                                CanonOutput& output,
                                Component& out_host) {
  CanonHostInfo host_info;
  DoHost(spec, host, CanonMode::kNonSpecialURL, output, host_info);
  out_host = host_info.out_host;
  return (host_info.family != CanonHostInfo::BROKEN);
}

bool CanonicalizeNonSpecialHost(std::u16string_view spec,
                                const Component& host,
                                CanonOutput& output,
                                Component& out_host) {
  CanonHostInfo host_info;
  DoHost(spec, host, CanonMode::kNonSpecialURL, output, host_info);
  out_host = host_info.out_host;
  return (host_info.family != CanonHostInfo::BROKEN);
}

void CanonicalizeHostVerbose(const char* spec,
                             const Component& host,
                             CanonOutput* output,
                             CanonHostInfo* host_info) {
  CanonicalizeHostVerbose(
      std::string_view(spec, host.is_valid() ? host.end() : 0), host, output,
      host_info);
}

void CanonicalizeHostVerbose(std::string_view spec,
                             const Component& host,
                             CanonOutput* output,
                             CanonHostInfo* host_info) {
  DCHECK(output);
  DCHECK(host_info);
  CanonicalizeSpecialHostVerbose(spec, host, *output, *host_info);
}

void CanonicalizeHostVerbose(std::u16string_view spec,
                             const Component& host,
                             CanonOutput* output,
                             CanonHostInfo* host_info) {
  DCHECK(output);
  DCHECK(host_info);
  CanonicalizeSpecialHostVerbose(spec, host, *output, *host_info);
}

void CanonicalizeSpecialHostVerbose(std::string_view spec,
                                    const Component& host,
                                    CanonOutput& output,
                                    CanonHostInfo& host_info) {
  DoHost(spec, host, CanonMode::kSpecialURL, output, host_info);
}

void CanonicalizeSpecialHostVerbose(std::u16string_view spec,
                                    const Component& host,
                                    CanonOutput& output,
                                    CanonHostInfo& host_info) {
  DoHost(spec, host, CanonMode::kSpecialURL, output, host_info);
}

void CanonicalizeFileHostVerbose(std::string_view spec,
                                 const Component& host,
                                 CanonOutput& output,
                                 CanonHostInfo& host_info) {
  DoHost(spec, host, CanonMode::kFileURL, output, host_info);
}

void CanonicalizeFileHostVerbose(std::u16string_view spec,
                                 const Component& host,
                                 CanonOutput& output,
                                 CanonHostInfo& host_info) {
  DoHost(spec, host, CanonMode::kFileURL, output, host_info);
}

bool CanonicalizeHostSubstring(std::string_view host_view,
                               CanonOutput* output) {
  return DoHostSubstring(host_view, output);
}

bool CanonicalizeHostSubstring(std::u16string_view host_view,
                               CanonOutput* output) {
  return DoHostSubstring(host_view, output);
}

void CanonicalizeNonSpecialHostVerbose(std::string_view spec,
                                       const Component& host,
                                       CanonOutput& output,
                                       CanonHostInfo& host_info) {
  DoHost(spec, host, CanonMode::kNonSpecialURL, output, host_info);
}

void CanonicalizeNonSpecialHostVerbose(std::u16string_view spec,
                                       const Component& host,
                                       CanonOutput& output,
                                       CanonHostInfo& host_info) {
  DoHost(spec, host, CanonMode::kNonSpecialURL, output, host_info);
}

}  // namespace url
