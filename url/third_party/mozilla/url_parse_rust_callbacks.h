// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef URL_THIRD_PARTY_MOZILLA_URL_PARSE_RUST_CALLBACKS_H_
#define URL_THIRD_PARTY_MOZILLA_URL_PARSE_RUST_CALLBACKS_H_

// The C++ functions that the Rust URL parser (url_parse_rust.rs) calls. This
// header is included by cxx-generated code, so it depends only on cxx.

#include <stdint.h>

#include "third_party/rust/cxx/v1/cxx.h"

namespace url::parse_rust {

// `url::IsStandard()` for the inner scheme of a filesystem: URL. Defined in
// url_parse.cc.
bool IsStandardScheme8(rust::Slice<const uint8_t> scheme);
bool IsStandardScheme16(rust::Slice<const uint16_t> scheme);

}  // namespace url::parse_rust

#endif  // URL_THIRD_PARTY_MOZILLA_URL_PARSE_RUST_CALLBACKS_H_
