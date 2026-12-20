// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "net/base/ip_address.h"

#include <stddef.h>

#include <algorithm>
#include <array>
#include <optional>
#include <string_view>

#include "base/check_op.h"
#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/notreached.h"
#include "base/strings/string_view_rust.h"
#include "base/strings/string_view_util.h"
#include "base/trace_event/memory_usage_estimator.h"
#include "base/values.h"
#include "net/base/ip_address_rust.rs.h"

// The parsing, formatting, classification, mask, prefix, CIDR and DNS64 logic
// is implemented in Rust (ip_address_core.rs, bridged by ip_address_rust.rs).
// This file maps the C++ types onto it. Addresses are passed as byte slices
// and results are written straight into an `IPAddressBytes` or a stack buffer,
// so none of these functions allocate, apart from returning a std::string.

namespace net {
namespace {

namespace ffi = ip_address_ffi;

// The prefix for IPv6 mapped IPv4 addresses.
// https://tools.ietf.org/html/rfc4291#section-2.5.5.2
constexpr uint8_t kIPv4MappedPrefix[] = {0, 0, 0, 0, 0,    0,
                                         0, 0, 0, 0, 0xFF, 0xFF};

// Longest IPAddress::ToString() output: an IPv6 address with no "::".
constexpr size_t kMaxAddressStringLength = 39;
// Longest IPAddressToStringWithPort() output: "[" + IPv6 + "]:65535".
constexpr size_t kMaxAddressWithPortStringLength = kMaxAddressStringLength + 8;

rust::Slice<const uint8_t> AsSlice(const IPAddressBytes& bytes) {
  return base::SpanToRustSlice(bytes.span());
}

rust::Slice<const uint8_t> AsSlice(std::string_view s) {
  return base::StringViewToRustSlice(s);
}

// All 16 bytes of `bytes`' storage, for Rust to write an address into. The
// caller then sets the size to the number of bytes written.
rust::Slice<uint8_t> StorageOf(IPAddressBytes& bytes) {
  return rust::Slice<uint8_t>(bytes.data(), 16);
}

}  // namespace

namespace internal {

bool ParseIPLiteralToBytesAtRuntime(std::string_view ip_literal,
                                    IPAddressBytes* bytes) {
  size_t len = ffi::parse_ip_literal(AsSlice(ip_literal), StorageOf(*bytes));
  bytes->Resize(len);
  return len != 0;
}

}  // namespace internal

bool IPAddressBytes::operator<(const IPAddressBytes& other) const {
  // While `span() < other.span()` alone would be sufficient to give a
  // consistent ordering, there's no need to sort lexicographically when sizes
  // are different.
  if (size_ == other.size_) {
    return span() < other.span();
  }
  return size_ < other.size_;
}

bool IPAddressBytes::operator==(const IPAddressBytes& other) const {
  return std::ranges::equal(*this, other);
}

void IPAddressBytes::Append(base::span<const uint8_t> data) {
  CHECK_LE(data.size(), static_cast<size_t>(16 - size_));
  size_ += data.size();
  base::span(*this).last(data.size()).copy_from(data);
}

size_t IPAddressBytes::EstimateMemoryUsage() const {
  return base::trace_event::EstimateMemoryUsage(bytes_);
}

// static
std::optional<IPAddress> IPAddress::FromValue(const base::Value& value) {
  if (!value.is_string()) {
    return std::nullopt;
  }

  return IPAddress::FromIPLiteral(value.GetString());
}

// static
std::optional<IPAddress> IPAddress::FromIPLiteral(std::string_view ip_literal) {
  IPAddress address;
  if (!address.AssignFromIPLiteral(ip_literal)) {
    return std::nullopt;
  }
  DCHECK(address.IsValid());
  return address;
}

bool IPAddress::IsPubliclyRoutable() const {
  return ffi::is_publicly_routable(AsSlice(ip_address_));
}

bool IPAddress::IsMulticast() const {
  return ffi::is_multicast(AsSlice(ip_address_));
}

bool IPAddress::IsZero() const {
  return ffi::is_zero(AsSlice(ip_address_));
}

bool IPAddress::IsIPv4MappedIPv6() const {
  return ffi::is_ipv4_mapped_ipv6(AsSlice(ip_address_));
}

bool IPAddress::IsLoopback() const {
  return ffi::is_loopback(AsSlice(ip_address_));
}

bool IPAddress::IsLinkLocal() const {
  return ffi::is_link_local(AsSlice(ip_address_));
}

bool IPAddress::IsUniqueLocalIPv6() const {
  return ffi::is_unique_local_ipv6(AsSlice(ip_address_));
}

std::vector<uint8_t> IPAddress::CopyBytesToVector() const {
  return std::vector<uint8_t>(ip_address_.begin(), ip_address_.end());
}

// static
IPAddress IPAddress::IPv4Localhost() {
  return IPAddress(127, 0, 0, 1);
}

// static
IPAddress IPAddress::IPv6Localhost() {
  return IPAddress(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1);
}

// static
IPAddress IPAddress::AllZeros(size_t num_zero_bytes) {
  CHECK_LE(num_zero_bytes, 16u);
  IPAddress result;
  result.ip_address_.Resize(num_zero_bytes);
  std::ranges::fill(result.ip_address_.span(), 0);
  return result;
}

// static
IPAddress IPAddress::IPv4AllZeros() {
  return AllZeros(kIPv4AddressSize);
}

// static
IPAddress IPAddress::IPv6AllZeros() {
  return AllZeros(kIPv6AddressSize);
}

// static
bool IPAddress::CreateIPv4Mask(IPAddress* ip_address,
                               size_t mask_prefix_length) {
  IPAddressBytes& bytes = ip_address->ip_address_;
  if (!ffi::create_mask(mask_prefix_length, kIPv4AddressSize,
                        StorageOf(bytes))) {
    return false;
  }
  bytes.Resize(kIPv4AddressSize);
  return true;
}

// static
bool IPAddress::CreateIPv6Mask(IPAddress* ip_address,
                               size_t mask_prefix_length) {
  IPAddressBytes& bytes = ip_address->ip_address_;
  if (!ffi::create_mask(mask_prefix_length, kIPv6AddressSize,
                        StorageOf(bytes))) {
    return false;
  }
  bytes.Resize(kIPv6AddressSize);
  return true;
}

bool IPAddress::operator==(const IPAddress& that) const = default;

bool IPAddress::operator<(const IPAddress& that) const {
  // Sort IPv4 before IPv6.
  if (ip_address_.size() != that.ip_address_.size()) {
    return ip_address_.size() < that.ip_address_.size();
  }

  return ip_address_ < that.ip_address_;
}

std::string IPAddress::ToString() const {
  std::array<uint8_t, kMaxAddressStringLength> buf{};
  size_t len = ffi::format_ip(AsSlice(ip_address_),
                              rust::Slice<uint8_t>(buf.data(), buf.size()));
  return std::string(base::as_string_view(base::span(buf).first(len)));
}

base::Value IPAddress::ToValue() const {
  DCHECK(IsValid());
  return base::Value(ToString());
}

size_t IPAddress::EstimateMemoryUsage() const {
  return base::trace_event::EstimateMemoryUsage(ip_address_);
}

std::string IPAddressToStringWithPort(const IPAddress& address, uint16_t port) {
  std::array<uint8_t, kMaxAddressWithPortStringLength> buf{};
  size_t len =
      ffi::format_ip_with_port(AsSlice(address.bytes()), port,
                               rust::Slice<uint8_t>(buf.data(), buf.size()));
  return std::string(base::as_string_view(base::span(buf).first(len)));
}

IPAddress ConvertIPv4ToIPv4MappedIPv6(const IPAddress& address) {
  CHECK(address.IsIPv4());
  // IPv4-mapped addresses are formed by:
  // <80 bits of zeros>  + <16 bits of ones> + <32-bit IPv4 address>.
  IPAddressBytes bytes;
  bytes.Append(kIPv4MappedPrefix);
  bytes.Append(address.bytes());
  return IPAddress(bytes);
}

IPAddress ConvertIPv4MappedIPv6ToIPv4(const IPAddress& address) {
  CHECK(address.IsIPv4MappedIPv6());

  return IPAddress(
      address.bytes().span().subspan(std::size(kIPv4MappedPrefix)));
}

bool IPAddressMatchesPrefix(const IPAddress& ip_address,
                            const IPAddress& ip_prefix,
                            size_t prefix_length_in_bits) {
  // Both the input IP address and the prefix IP address should be either IPv4
  // or IPv6.
  CHECK(ip_address.IsValid());
  CHECK(ip_prefix.IsValid());

  CHECK_LE(prefix_length_in_bits, ip_prefix.size() * 8);

  // An IPv4/IPv6 mismatch compares the IPv4 side as IPv4-mapped IPv6.
  return ffi::matches_prefix(AsSlice(ip_address.bytes()),
                             AsSlice(ip_prefix.bytes()), prefix_length_in_bits);
}

bool ParseCIDRBlock(std::string_view cidr_literal,
                    IPAddress* ip_address,
                    size_t* prefix_length_in_bits) {
  // We expect CIDR notation to match one of these two templates:
  //   <IPv4-literal> "/" <number of bits>
  //   <IPv6-literal> "/" <number of bits>
  IPAddressBytes bytes;
  ffi::CidrResult result =
      ffi::parse_cidr_block(AsSlice(cidr_literal), StorageOf(bytes));
  switch (result.status) {
    case ffi::CidrStatus::BadFormat:
      // `ip_address` is left untouched.
      return false;
    case ffi::CidrStatus::BadAddress:
      *ip_address = IPAddress();
      return false;
    case ffi::CidrStatus::BadPrefix:
      bytes.Resize(result.address_len);
      *ip_address = IPAddress(bytes);
      return false;
    case ffi::CidrStatus::Ok:
      bytes.Resize(result.address_len);
      *ip_address = IPAddress(bytes);
      *prefix_length_in_bits = result.prefix_len;
      return true;
  }
  NOTREACHED();
}

std::optional<IPAddress> ParseCIDRBlockNonStandardURLFormat(
    std::string_view cidr_literal,
    size_t* prefix_length_in_bits) {
  // We expect CIDR notation to match one of these two templates:
  //   <IPv4-literal> "/" <number of bits>
  //   [<IPv6-literal>] "/" <number of bits>
  IPAddressBytes bytes;
  size_t prefix_length = 0;
  size_t len = ffi::parse_cidr_block_url_format(
      AsSlice(cidr_literal), StorageOf(bytes), prefix_length);
  if (len == 0) {
    return std::nullopt;
  }
  bytes.Resize(len);
  *prefix_length_in_bits = prefix_length;
  return IPAddress(bytes);
}

bool ParseURLHostnameToAddress(std::string_view hostname,
                               IPAddress* ip_address) {
  // An IPv6 literal must be in square brackets; an IPv4 literal must not.
  // As before, a literal of the wrong family is still stored in `ip_address`.
  IPAddressBytes bytes;
  ffi::HostnameResult result =
      ffi::parse_url_hostname(AsSlice(hostname), StorageOf(bytes));
  bytes.Resize(result.address_len);
  *ip_address = IPAddress(bytes);
  return result.ok;
}

size_t CommonPrefixLength(const IPAddress& a1, const IPAddress& a2) {
  DCHECK_EQ(a1.size(), a2.size());
  return ffi::common_prefix_length(AsSlice(a1.bytes()), AsSlice(a2.bytes()));
}

size_t MaskPrefixLength(const IPAddress& mask) {
  return ffi::mask_prefix_length(AsSlice(mask.bytes()));
}

Dns64PrefixLength ExtractPref64FromIpv4onlyArpaAAAA(const IPAddress& address) {
  DCHECK(address.IsIPv6());
  return static_cast<Dns64PrefixLength>(
      ffi::extract_pref64(AsSlice(address.bytes())));
}

IPAddress ConvertIPv4ToIPv4EmbeddedIPv6(const IPAddress& ipv4_address,
                                        const IPAddress& ipv6_address,
                                        Dns64PrefixLength prefix_length) {
  DCHECK(ipv4_address.IsIPv4());
  DCHECK(ipv6_address.IsIPv6());

  IPAddressBytes bytes;
  size_t len = ffi::embed_ipv4_in_ipv6(
      AsSlice(ipv4_address.bytes()), AsSlice(ipv6_address.bytes()),
      static_cast<uint8_t>(prefix_length), StorageOf(bytes));
  bytes.Resize(len);
  return IPAddress(bytes);
}

}  // namespace net
