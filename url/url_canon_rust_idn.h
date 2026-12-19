// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef URL_URL_CANON_RUST_IDN_H_
#define URL_URL_CANON_RUST_IDN_H_

// The C++ function that the Rust host canonicalizer (url_canon_rust.rs) calls.
// This header is included by cxx-generated code, so it depends only on cxx.

#include <stdint.h>

#include "third_party/rust/cxx/v1/cxx.h"

namespace url::canon_rust {

// `url::IDNToASCII()`, which uses ICU: converts `source` and appends the
// result to `out`. Defined in url_canon_rust_support.cc.
bool IdnToAscii(rust::Slice<const uint16_t> source, rust::Vec<uint16_t>& out);

}  // namespace url::canon_rust

#endif  // URL_URL_CANON_RUST_IDN_H_
