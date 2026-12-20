// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef URL_URL_CANON_RUST_SUPPORT_H_
#define URL_URL_CANON_RUST_SUPPORT_H_

// Glue between the C++ canonicalization API in url_canon.h and its Rust
// implementation (url_canon_core.rs, exposed by the cxx bridge in
// url_canon_rust.rs). Internal to //url.

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <string_view>
#include <utility>

#include "base/check_op.h"
#include "base/containers/span.h"
#include "third_party/rust/cxx/v1/cxx.h"
#include "url/url_canon.h"
#include "url/url_canon_rust.rs.h"

namespace url::canon_rust {

// Bits of the `features` argument of the Rust functions.
inline constexpr uint8_t kFeaturePreservePercentEncodedDotInPath = 1 << 0;
inline constexpr uint8_t kFeatureNonSpecialLeadingSlashHandling = 1 << 1;
inline constexpr uint8_t kFeatureDisallowSpaceInHost = 1 << 2;

// `ResolveResult::action` values (see url_canon_rust.rs).
inline constexpr uint8_t kResolveDone = 0;
inline constexpr uint8_t kResolveNeedsQueryAndRef = 1;
inline constexpr uint8_t kResolveAbsoluteFile = 2;
inline constexpr uint8_t kResolveRelativeHost = 3;

// The url_features.h flags that path and host canonicalization need, as
// `kFeature*` bits.
uint8_t PathFeatures();
uint8_t HostFeatures();

// `url::CanonMode` as the Rust side numbers it.
inline uint8_t ToRust(CanonMode mode) {
  switch (mode) {
    case CanonMode::kSpecialURL:
      return 0;
    case CanonMode::kNonSpecialURL:
      return 1;
    case CanonMode::kFileURL:
      return 2;
  }
  return 0;
}

inline Comp ToRust(const Component& c) {
  return Comp{c.begin, c.len};
}

inline Component FromRust(const Comp& c) {
  return Component(c.begin, c.len);
}

inline rust::Slice<const uint8_t> ToRust(std::string_view s) {
  return rust::Slice<const uint8_t>(reinterpret_cast<const uint8_t*>(s.data()),
                                    s.size());
}

// char16_t and uint16_t have the same size, alignment and representation.
inline rust::Slice<const uint16_t> ToRust(std::u16string_view s) {
  return rust::Slice<const uint16_t>(
      reinterpret_cast<const uint16_t*>(s.data()), s.size());
}

// Lets a Rust function write into `output` in place, starting at
// `region_begin`. Bytes from `region_begin` to the current end of `output` are
// handed to Rust as earlier output it may read (for ".." in paths); usually
// there are none.
//
// `write` receives the writable tail of the buffer and returns the length of
// the region it produced. If that is larger than the tail, the output did not
// fit: the buffer is grown and `write` runs again from the start. `size_hint`
// is the expected number of new bytes, so the common case is a single pass
// that does not allocate (the buffer usually has room already).
//
// A retry starts over from the same buffer, so when there is earlier output
// in the region (which `write` may overwrite), `size_hint` must be an upper
// bound that guarantees a single pass.
template <typename Write>
size_t AppendWithRust(CanonOutput& output,
                      size_t region_begin,
                      size_t size_hint,
                      Write&& write) {
  size_t want = output.length() - region_begin + size_hint;
  for (;;) {
    output.ReserveSizeIfNeeded(region_begin + want);
    base::span<char> tail = output.Span().subspan(region_begin);
    const size_t len = write(rust::Slice<uint8_t>(
        reinterpret_cast<uint8_t*>(tail.data()), tail.size()));
    if (len <= tail.size()) {
      output.set_length(region_begin + len);
      return len;
    }
    CHECK_EQ(output.length(), region_begin);
    want = std::max(len, tail.size() * 2);
  }
}

// As above, for output appended at the current end of `output`.
template <typename Write>
size_t AppendWithRust(CanonOutput& output, size_t size_hint, Write&& write) {
  return AppendWithRust(output, output.length(), size_hint,
                        std::forward<Write>(write));
}

}  // namespace url::canon_rust

#endif  // URL_URL_CANON_RUST_SUPPORT_H_
