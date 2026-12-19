// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Detecting mime types is a tricky business because we need to balance
// compatibility concerns with security issues.  Here is a survey of how other
// browsers behave and then a description of how we intend to behave.
//
// HTML payload, no Content-Type header:
// * IE 7: Render as HTML
// * Firefox 2: Render as HTML
// * Safari 3: Render as HTML
// * Opera 9: Render as HTML
//
// Here the choice seems clear:
// => Chrome: Render as HTML
//
// HTML payload, Content-Type: "text/plain":
// * IE 7: Render as HTML
// * Firefox 2: Render as text
// * Safari 3: Render as text (Note: Safari will Render as HTML if the URL
//                                   has an HTML extension)
// * Opera 9: Render as text
//
// Here we choose to follow the majority (and break some compatibility with IE).
// Many folks dislike IE's behavior here.
// => Chrome: Render as text
// We generalize this as follows.  If the Content-Type header is text/plain
// we won't detect dangerous mime types (those that can execute script).
//
// HTML payload, Content-Type: "application/octet-stream":
// * IE 7: Render as HTML
// * Firefox 2: Download as application/octet-stream
// * Safari 3: Render as HTML
// * Opera 9: Render as HTML
//
// We follow Firefox.
// => Chrome: Download as application/octet-stream
// One factor in this decision is that IIS 4 and 5 will send
// application/octet-stream for .xhtml files (because they don't recognize
// the extension).  We did some experiments and it looks like this doesn't occur
// very often on the web.  We choose the more secure option.
//
// GIF payload, no Content-Type header:
// * IE 7: Render as GIF
// * Firefox 2: Render as GIF
// * Safari 3: Download as Unknown (Note: Safari will Render as GIF if the
//                                        URL has a GIF extension)
// * Opera 9: Render as GIF
//
// The choice is clear.
// => Chrome: Render as GIF
// Once we decide to render HTML without a Content-Type header, there isn't much
// reason not to render GIFs.
//
// GIF payload, Content-Type: "text/plain":
// * IE 7: Render as GIF
// * Firefox 2: Download as application/octet-stream (Note: Firefox will
//                              Download as GIF if the URL has a GIF extension)
// * Safari 3: Download as Unknown (Note: Safari will Render as GIF if the
//                                        URL has a GIF extension)
// * Opera 9: Render as GIF
//
// Displaying as text/plain makes little sense as the content will look like
// gibberish.  Here, we could change our minds and download.
// => Chrome: Render as GIF
//
// GIF payload, Content-Type: "application/octet-stream":
// * IE 7: Render as GIF
// * Firefox 2: Download as application/octet-stream (Note: Firefox will
//                              Download as GIF if the URL has a GIF extension)
// * Safari 3: Download as Unknown (Note: Safari will Render as GIF if the
//                                        URL has a GIF extension)
// * Opera 9: Render as GIF
//
// We used to render as GIF here, but the problem is that some sites want to
// trigger downloads by sending application/octet-stream (even though they
// should be sending Content-Disposition: attachment).  Although it is safe
// to render as GIF from a security perspective, we actually get better
// compatibility if we don't sniff from application/octet-stream at all.
// => Chrome: Download as application/octet-stream
//
// Note that our definition of HTML payload is much stricter than IE's
// definition and roughly the same as Firefox's definition.

#include "net/base/mime_sniffer.h"

#include <optional>
#include <string>
#include <string_view>

#include "base/check.h"
#include "base/check_op.h"
#include "base/strings/string_util.h"
#include "base/strings/string_view_rust.h"
#include "build/build_config.h"
#include "net/base/mime_sniffer_rust.rs.h"
#include "net/http/http_response_headers.h"
#include "url/gurl.h"

// The sniffing itself is implemented in Rust, in mime_sniffer_core.rs. This
// file adapts GURL, HttpResponseHeaders and std::string to it.

namespace net {

namespace {

using base::RustStrToStringView;
using base::StringViewToRustSlice;

}  // namespace

bool ShouldSniffMimeType(const GURL& url,
                         const HttpResponseHeaders* http_response_headers,
                         std::string_view mime_type) {
  bool sniffable_scheme = url.is_empty() || url.SchemeIsHTTPOrHTTPS() ||
#if BUILDFLAG(IS_ANDROID)
                          url.SchemeIs("content") ||
#endif
                          url.SchemeIsFile() || url.SchemeIsFileSystem();
  if (!sniffable_scheme) {
    return false;
  }

  // If the "x-content-type-options" header is "nosniff", do not sniff. Only the
  // first matching header is checked, per the fetch spec.
  if (http_response_headers) {
    std::optional<std::string_view> header =
        http_response_headers->EnumerateHeader(/*iter=*/nullptr,
                                               "x-content-type-options");
    if (header && base::EqualsCaseInsensitiveASCII(*header, "nosniff")) {
      return false;
    }
  }

  return mime_sniffer_rust::is_sniffable_mime_type(
      StringViewToRustSlice(mime_type));
}

bool SniffMimeType(std::string_view content,
                   const GURL& url,
                   const std::string& type_hint,
                   ForceSniffFileUrlsForHtml force_sniff_file_url_for_html,
                   std::string* result) {
  // Sanity check.
  DCHECK_LT(content.length(), 1000000U);
  DCHECK(result);

  mime_sniffer_rust::SniffResult sniffed = mime_sniffer_rust::sniff_mime_type(
      StringViewToRustSlice(content), url.SchemeIsFile(),
      StringViewToRustSlice(url.path()), StringViewToRustSlice(type_hint),
      force_sniff_file_url_for_html == ForceSniffFileUrlsForHtml::kEnabled);
  // An empty type means "keep the hint". Assigning once, at the end, also
  // keeps `type_hint` valid if it aliases `*result`.
  if (sniffed.mime_type.empty()) {
    result->assign(type_hint);
  } else {
    result->assign(RustStrToStringView(sniffed.mime_type));
  }
  return sniffed.have_enough_content;
}

bool SniffMimeTypeFromLocalData(std::string_view content, std::string* result) {
  rust::Str sniffed = mime_sniffer_rust::sniff_mime_type_from_local_data(
      StringViewToRustSlice(content));
  if (sniffed.empty()) {
    return false;
  }
  result->assign(RustStrToStringView(sniffed));
  return true;
}

bool LooksLikeBinary(std::string_view content) {
  return mime_sniffer_rust::looks_like_binary(StringViewToRustSlice(content));
}

}  // namespace net
