// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef URL_URL_CANON_RUST_HOST_INFO_H_
#define URL_URL_CANON_RUST_HOST_INFO_H_

#include <stddef.h>

#include <algorithm>

#include "url/url_canon.h"
#include "url/url_canon_rust.rs.h"

namespace url::canon_rust {

// Converts between `url::CanonHostInfo` and the Rust bridge's `HostInfo`.
// `region_begin` is the output position where Rust starts writing: Rust
// positions are relative to it.
inline HostInfo ToRust(const CanonHostInfo& info, size_t region_begin) {
  HostInfo r;
  r.family = static_cast<uint8_t>(info.family);
  r.num_ipv4_components = info.num_ipv4_components;
  std::copy(info.address.begin(), info.address.end(), r.address.begin());
  // Rust works in coordinates relative to where it starts writing.
  r.out_host_begin = info.out_host.begin - static_cast<int>(region_begin);
  r.out_host_len = info.out_host.len;
  return r;
}

inline void FromRust(const HostInfo& r,
                     size_t region_begin,
                     CanonHostInfo& info) {
  info.family = static_cast<CanonHostInfo::Family>(r.family);
  info.num_ipv4_components = r.num_ipv4_components;
  std::copy(r.address.begin(), r.address.end(), info.address.begin());
  info.out_host = Component(r.out_host_begin + static_cast<int>(region_begin),
                            r.out_host_len);
}

}  // namespace url::canon_rust

#endif  // URL_URL_CANON_RUST_HOST_INFO_H_
