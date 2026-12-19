// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "url/url_canon_ip.h"

#include <stdint.h>

#include <string_view>

#include "base/check_op.h"
#include "url/url_canon_internal.h"
#include "url/url_canon_rust.rs.h"
#include "url/url_canon_rust_host_info.h"
#include "url/url_canon_rust_support.h"

// IP address canonicalization is implemented in Rust (url_canon_core.rs).
//
// The parsers in url_canon_ip.h stay in C++ because they are constexpr and
// //net uses them in constant expressions. The Rust code has its own copy,
// which the differential test checks against them.

namespace url {

namespace {

// The longest canonical address is a bracketed IPv6 address, 41 bytes.
constexpr size_t kMaxIPAddressLength = 64;

template <typename CHAR, typename Call>
void DoCanonicalizeAddress(std::basic_string_view<CHAR> host_view,
                           CanonOutput& output,
                           CanonHostInfo& host_info,
                           Call&& call) {
  const size_t begin = output.length();
  const canon_rust::HostInfo info_in = canon_rust::ToRust(host_info, begin);
  canon_rust::HostInfo info_out;
  canon_rust::AppendWithRust(
      output, kMaxIPAddressLength, [&](rust::Slice<uint8_t> out) {
        info_out = info_in;
        return call(canon_rust::ToRust(host_view), out, info_out);
      });
  canon_rust::FromRust(info_out, begin, host_info);
}

}  // namespace

base::span<const uint8_t> CanonHostInfo::AddressSpan() const {
  return base::span(address).first(static_cast<size_t>(AddressLength()));
}

void AppendIPv4Address(base::span<const uint8_t> address, CanonOutput* output) {
  DCHECK_GE(address.size(), 4u);
  canon_rust::AppendWithRust(
      *output, kMaxIPAddressLength, [&](rust::Slice<uint8_t> out) {
        return canon_rust::append_ipv4_address(
            rust::Slice<const uint8_t>(address.data(), 4), out);
      });
}

void AppendIPv6Address(base::span<const uint8_t> address, CanonOutput* output) {
  DCHECK_GE(address.size(), 16u);
  canon_rust::AppendWithRust(
      *output, kMaxIPAddressLength, [&](rust::Slice<uint8_t> out) {
        return canon_rust::append_ipv6_address(
            rust::Slice<const uint8_t>(address.data(), 16), out);
      });
}

void CanonicalizeIPAddress(std::string_view host_view,
                           CanonOutput* output,
                           CanonHostInfo* host_info) {
  DoCanonicalizeAddress(host_view, *output, *host_info,
                        [](auto in, auto out, canon_rust::HostInfo& info) {
                          return canon_rust::ip_address8(in, out, info);
                        });
}

void CanonicalizeIPAddress(std::u16string_view host_view,
                           CanonOutput* output,
                           CanonHostInfo* host_info) {
  DoCanonicalizeAddress(host_view, *output, *host_info,
                        [](auto in, auto out, canon_rust::HostInfo& info) {
                          return canon_rust::ip_address16(in, out, info);
                        });
}

void CanonicalizeIPv6Address(std::string_view host_view,
                             CanonOutput& output,
                             CanonHostInfo& host_info) {
  DoCanonicalizeAddress(host_view, output, host_info,
                        [](auto in, auto out, canon_rust::HostInfo& info) {
                          return canon_rust::ipv6_address8(in, out, info);
                        });
}

void CanonicalizeIPv6Address(std::u16string_view host_view,
                             CanonOutput& output,
                             CanonHostInfo& host_info) {
  DoCanonicalizeAddress(host_view, output, host_info,
                        [](auto in, auto out, canon_rust::HostInfo& info) {
                          return canon_rust::ipv6_address16(in, out, info);
                        });
}

}  // namespace url
