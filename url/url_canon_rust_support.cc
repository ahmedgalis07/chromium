// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "url/url_canon_rust_support.h"

#include <string_view>

#include "url/url_canon.h"
#include "url/url_canon_rust_idn.h"
#include "url/url_features.h"
#include "url/url_util.h"

namespace url::canon_rust {

uint8_t PathFeatures() {
  uint8_t features = 0;
  if (IsPreservingPercentEncodedDotInPath()) {
    features |= kFeaturePreservePercentEncodedDotInPath;
  }
  if (IsNonSpecialLeadingSlashHandlingEnabled()) {
    features |= kFeatureNonSpecialLeadingSlashHandling;
  }
  return features;
}

uint8_t HostFeatures() {
  return IsDisallowingSpaceCharacterInURLHostParsing()
             ? kFeatureDisallowSpaceInHost
             : 0;
}

bool IdnToAscii(rust::Slice<const uint16_t> source, rust::Vec<uint16_t>& out) {
  RawCanonOutputW<1024> ascii;
  if (!IDNToASCII(
          std::u16string_view(reinterpret_cast<const char16_t*>(source.data()),
                              source.size()),
          &ascii)) {
    return false;
  }
  out.reserve(out.size() + ascii.length());
  for (char16_t c : ascii.view()) {
    out.push_back(static_cast<uint16_t>(c));
  }
  return true;
}

bool SchemeIsStandard(rust::Slice<const uint8_t> scheme) {
  return IsStandard(std::string_view(
      reinterpret_cast<const char*>(scheme.data()), scheme.size()));
}

}  // namespace url::canon_rust
