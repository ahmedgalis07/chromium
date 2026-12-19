// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "base/json/json_writer.h"

#include <stdint.h>

#include <string_view>
#include <variant>

#include "base/check.h"
#include "base/check_op.h"
#include "base/containers/span.h"
#include "base/containers/span_rust.h"
#include "base/json/json_writer_rust.rs.h"
#include "base/logging.h"
#include "base/values.h"
#include "third_party/rust/cxx/v1/cxx.h"

namespace base {

// The output formatting (numbers, string escaping, punctuation, line breaks
// and indentation) is implemented in Rust, in json_writer_core.rs and
// string_escape_core.rs, exposed through the cxx bridge in
// json_writer_rust.rs. This file walks the base::Value tree, which lives in
// C++, and hands each piece to Rust, which appends to the output string.

namespace {

rust::Slice<const uint8_t> ToRustSlice(std::string_view str) {
  return SpanToRustSlice(as_byte_span(str));
}

}  // namespace

// static
bool JSONWriter::Write(ValueView node, std::string* json, size_t max_depth) {
  return WriteWithOptions(node, 0, json, max_depth);
}

// static
bool JSONWriter::WriteWithOptions(ValueView node,
                                  int options,
                                  std::string* json,
                                  size_t max_depth) {
  CHECK_GT(max_depth, 0u);
  CHECK_LE(max_depth, json_internal::kAbsoluteMaxDepth);
  // Keep any capacity the caller's string already has. Unlike before, don't
  // reserve 1 KiB up front: most JSON written is far smaller, and the
  // returned strings of WriteJson() kept that slack for their whole life.
  json->clear();

  // `max_depth` includes the top level of the JSON input, which is where
  // serialization starts. Subtract 1 to count the top level now.
  JSONWriter writer(options, json);
  bool result = node.Visit([&writer, max_depth](const auto& member) {
    return writer.BuildJSONString(member, /*indent_depth=*/0, max_depth - 1);
  });

  if (options & OPTIONS_PRETTY_PRINT) {
    internal::json_line_ending(*json);
  }

  return result;
}

JSONWriter::JSONWriter(int options, std::string* json)
    : omit_binary_values_((options & OPTIONS_OMIT_BINARY_VALUES) != 0),
      omit_double_type_preservation_(
          (options & OPTIONS_OMIT_DOUBLE_TYPE_PRESERVATION) != 0),
      pretty_print_((options & OPTIONS_PRETTY_PRINT) != 0),
      json_string_(json) {
  DCHECK(json);
}

bool JSONWriter::BuildJSONString(std::monostate node,
                                 size_t indent_depth,
                                 size_t max_depth) {
  json_string_->append("null");
  return true;
}

bool JSONWriter::BuildJSONString(bool node,
                                 size_t indent_depth,
                                 size_t max_depth) {
  json_string_->append(node ? std::string_view("true")
                            : std::string_view("false"));
  return true;
}

bool JSONWriter::BuildJSONString(int node,
                                 size_t indent_depth,
                                 size_t max_depth) {
  internal::json_write_int(node, *json_string_);
  return true;
}

bool JSONWriter::BuildJSONString(double node,
                                 size_t indent_depth,
                                 size_t max_depth) {
  internal::json_write_double(node, omit_double_type_preservation_,
                              *json_string_);
  return true;
}

bool JSONWriter::BuildJSONString(std::string_view node,
                                 size_t indent_depth,
                                 size_t max_depth) {
  internal::escape_json_string(ToRustSlice(node), /*put_in_quotes=*/true,
                               *json_string_);
  return true;
}

bool JSONWriter::BuildJSONString(const Value::BlobStorage& node,
                                 size_t indent_depth,
                                 size_t max_depth) {
  // Successful only if we're allowed to omit it.
  DLOG_IF(ERROR, !omit_binary_values_) << "Cannot serialize binary value.";
  return omit_binary_values_;
}

bool JSONWriter::BuildJSONString(const DictValue& node,
                                 size_t indent_depth,
                                 size_t max_depth) {
  if (max_depth == 0) {
    return false;
  }
  --max_depth;

  internal::json_begin_dict(pretty_print_, *json_string_);

  bool first_value_has_been_output = false;
  bool result = true;
  for (const auto [key, value] : node) {
    if (omit_binary_values_ && value.type() == Value::Type::BINARY) {
      continue;
    }

    // Writes the separator, indentation, key and colon.
    internal::json_dict_key(ToRustSlice(key), !first_value_has_been_output,
                            pretty_print_, indent_depth, *json_string_);

    result &= value.Visit(
        [this, indent_depth = indent_depth + 1, max_depth](const auto& member) {
          return BuildJSONString(member, indent_depth, max_depth);
        });

    first_value_has_been_output = true;
  }

  internal::json_end_dict(first_value_has_been_output, pretty_print_,
                          indent_depth, *json_string_);
  return result;
}

bool JSONWriter::BuildJSONString(const ListValue& node,
                                 size_t indent_depth,
                                 size_t max_depth) {
  if (max_depth == 0) {
    return false;
  }
  --max_depth;

  internal::json_begin_list(pretty_print_, *json_string_);

  bool first_value_has_been_output = false;
  bool result = true;
  for (const auto& value : node) {
    if (omit_binary_values_ && value.type() == Value::Type::BINARY) {
      continue;
    }

    if (first_value_has_been_output) {
      internal::json_list_separator(pretty_print_, *json_string_);
    }

    result &= value.Visit([this, indent_depth, max_depth](const auto& member) {
      return BuildJSONString(member, indent_depth, max_depth);
    });

    first_value_has_been_output = true;
  }

  internal::json_end_list(pretty_print_, *json_string_);
  return result;
}

std::optional<std::string> WriteJson(ValueView node, size_t max_depth) {
  std::string result;
  if (!JSONWriter::Write(node, &result, max_depth)) {
    return std::nullopt;
  }
  return result;
}

std::optional<std::string> WriteJsonWithOptions(ValueView node,
                                                uint32_t options,
                                                size_t max_depth) {
  std::string result;
  if (!JSONWriter::WriteWithOptions(node, static_cast<int>(options), &result,
                                    max_depth)) {
    return std::nullopt;
  }
  return result;
}

}  // namespace base
