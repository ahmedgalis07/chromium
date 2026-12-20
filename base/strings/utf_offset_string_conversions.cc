// Copyright 2011 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/strings/utf_offset_string_conversions.h"

#include <stddef.h>
#include <stdint.h>

#include <cstddef>
#include <string_view>
#include <type_traits>

#include "base/check.h"
#include "base/strings/utf_string_conversions.h"
#include "base/strings/utf_string_conversions_rust.rs.h"
#include "third_party/rust/cxx/v1/cxx.h"

// The logic lives in Rust, in utf_string_conversions_core.rs. The bridge sees
// an `Adjustments` vector as a flat slice of `size_t`, three per adjustment.

namespace base {

namespace {

using Adjustment = OffsetAdjuster::Adjustment;
using Adjustments = OffsetAdjuster::Adjustments;

static_assert(std::is_standard_layout_v<Adjustment>);
static_assert(std::is_trivially_copyable_v<Adjustment>);
static_assert(sizeof(Adjustment) == 3 * sizeof(size_t));
static_assert(offsetof(Adjustment, original_offset) == 0);
static_assert(offsetof(Adjustment, original_length) == sizeof(size_t));
static_assert(offsetof(Adjustment, output_length) == 2 * sizeof(size_t));

rust::Slice<const size_t> AsRustSlice(const Adjustments& adjustments) {
  return rust::Slice<const size_t>(
      reinterpret_cast<const size_t*>(adjustments.data()),
      3 * adjustments.size());
}

rust::Slice<size_t> AsMutableRustSlice(Adjustments& adjustments) {
  return rust::Slice<size_t>(reinterpret_cast<size_t*>(adjustments.data()),
                             3 * adjustments.size());
}

rust::Slice<size_t> AsMutableRustSlice(std::vector<size_t>& offsets) {
  return rust::Slice<size_t>(offsets.data(), offsets.size());
}

rust::Slice<const uint8_t> AsRustSlice(std::string_view s) {
  return rust::Slice<const uint8_t>(reinterpret_cast<const uint8_t*>(s.data()),
                                    s.size());
}

rust::Slice<const uint16_t> AsRustSlice(std::u16string_view s) {
  return rust::Slice<const uint16_t>(
      reinterpret_cast<const uint16_t*>(s.data()), s.size());
}

void SetOutOfRangeOffsetsToNpos(size_t length, std::vector<size_t>* offsets) {
  for (size_t& offset : *offsets) {
    if (offset > length) {
      offset = std::u16string::npos;
    }
  }
}

}  // namespace

OffsetAdjuster::Adjustment::Adjustment(size_t original_offset,
                                       size_t original_length,
                                       size_t output_length)
    : original_offset(original_offset),
      original_length(original_length),
      output_length(output_length) {}

// static
void OffsetAdjuster::AdjustOffsets(const Adjustments& adjustments,
                                   std::vector<size_t>* offsets_for_adjustment,
                                   size_t limit) {
  DCHECK(offsets_for_adjustment);
  internal::adjust_offsets(AsRustSlice(adjustments),
                           AsMutableRustSlice(*offsets_for_adjustment), limit);
}

// static
void OffsetAdjuster::AdjustOffset(const Adjustments& adjustments,
                                  size_t* offset,
                                  size_t limit) {
  DCHECK(offset);
  *offset = internal::adjust_offset(AsRustSlice(adjustments), *offset, limit);
}

// static
void OffsetAdjuster::UnadjustOffsets(
    const Adjustments& adjustments,
    std::vector<size_t>* offsets_for_unadjustment) {
  if (!offsets_for_unadjustment) {
    return;
  }
  internal::unadjust_offsets(AsRustSlice(adjustments),
                             AsMutableRustSlice(*offsets_for_unadjustment));
}

// static
void OffsetAdjuster::UnadjustOffset(const Adjustments& adjustments,
                                    size_t* offset) {
  *offset = internal::unadjust_offset(AsRustSlice(adjustments), *offset);
}

// static
void OffsetAdjuster::MergeSequentialAdjustments(
    const Adjustments& first_adjustments,
    Adjustments* adjustments_on_adjusted_string) {
  if (first_adjustments.empty()) {
    // Nothing to merge: the result is `adjustments_on_adjusted_string`.
    return;
  }
  // The merged list is at most as long as both inputs together.
  Adjustments merged(
      first_adjustments.size() + adjustments_on_adjusted_string->size(),
      Adjustment(0, 0, 0));
  const size_t written = internal::merge_sequential_adjustments(
      AsRustSlice(first_adjustments),
      AsRustSlice(*adjustments_on_adjusted_string), AsMutableRustSlice(merged));
  merged.erase(merged.begin() + static_cast<ptrdiff_t>(written / 3),
               merged.end());
  *adjustments_on_adjusted_string = std::move(merged);
}

bool UTF8ToUTF16WithAdjustments(
    std::string_view src,
    std::u16string* output,
    base::OffsetAdjuster::Adjustments* adjustments) {
  if (!adjustments) {
    return UTF8ToUTF16(src, output);
  }
  const auto src_slice = AsRustSlice(src);
  adjustments->assign(internal::utf8_to_utf16_adjustment_count(src_slice),
                      Adjustment(0, 0, 0));
  bool success = true;
  // UTF-8 never decodes to more code units than it has bytes.
  output->resize_and_overwrite(src.size(), [&](char16_t* p, size_t n) {
    return internal::utf8_to_utf16_with_adjustments(
        src_slice, rust::Slice<uint16_t>(reinterpret_cast<uint16_t*>(p), n),
        AsMutableRustSlice(*adjustments), success);
  });
  if (output->capacity() - output->size() > output->size() / 8) {
    output->shrink_to_fit();
  }
  return success;
}

std::u16string UTF8ToUTF16WithAdjustments(
    std::string_view utf8,
    base::OffsetAdjuster::Adjustments* adjustments) {
  std::u16string result;
  UTF8ToUTF16WithAdjustments(utf8, &result, adjustments);
  return result;
}

std::u16string UTF8ToUTF16AndAdjustOffsets(
    std::string_view utf8,
    std::vector<size_t>* offsets_for_adjustment) {
  SetOutOfRangeOffsetsToNpos(utf8.length(), offsets_for_adjustment);
  OffsetAdjuster::Adjustments adjustments;
  std::u16string result = UTF8ToUTF16WithAdjustments(utf8, &adjustments);
  OffsetAdjuster::AdjustOffsets(adjustments, offsets_for_adjustment);
  return result;
}

std::string UTF16ToUTF8AndAdjustOffsets(
    std::u16string_view utf16,
    std::vector<size_t>* offsets_for_adjustment) {
  SetOutOfRangeOffsetsToNpos(utf16.length(), offsets_for_adjustment);
  const auto src_slice = AsRustSlice(utf16);
  size_t adjustment_count = 0;
  const size_t length =
      internal::utf16_to_utf8_len_with_adjustments(src_slice, adjustment_count);
  OffsetAdjuster::Adjustments adjustments(adjustment_count,
                                          Adjustment(0, 0, 0));
  std::string result;
  result.resize_and_overwrite(length, [&](char* p, size_t n) {
    internal::utf16_to_utf8_with_adjustments(
        src_slice, rust::Slice<uint8_t>(reinterpret_cast<uint8_t*>(p), n),
        AsMutableRustSlice(adjustments));
    return n;
  });
  OffsetAdjuster::AdjustOffsets(adjustments, offsets_for_adjustment);
  return result;
}

}  // namespace base
