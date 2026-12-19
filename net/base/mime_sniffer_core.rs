// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The MIME type sniffing logic behind `net/base/mime_sniffer.h`, in plain
//! Rust with no FFI dependency.
//!
//! See the comment at the top of mime_sniffer.cc for the reasoning behind
//! what is sniffed when. Everything here works on bytes, never allocates, and
//! returns `&'static str` MIME types, so the C++ caller assigns its output
//! string at most once per call.
//!
//! The URL is reduced by the caller to the two facts this code needs: whether
//! its scheme is `file`, and its path.

/// Mirrors `net::kMaxBytesToSniff`.
pub const MAX_BYTES_TO_SNIFF: usize = 1024;

/// The number of content bytes needed to use all of `MAGIC_NUMBERS` and
/// `CRX_MAGIC_NUMBERS`.
const BYTES_REQUIRED_FOR_MAGIC: usize = 42;

/// The number of content bytes needed to use all of `OFFICE_MAGIC_NUMBERS`.
const BYTES_REQUIRED_FOR_OFFICE_MAGIC: usize = 8;

/// How much content `sniff_for_html` looks at.
const BYTES_FOR_HTML: usize = 512;

/// How much content `sniff_xml` looks at.
const BYTES_FOR_XML: usize = 300;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Match {
    /// Byte for byte, except that a `.` in the pattern matches any byte.
    Exact,
    /// ASCII case-insensitive prefix match, with no wildcard.
    CaseInsensitive,
    /// As `Exact`, after ANDing each content byte with the mask byte.
    Masked(&'static [u8]),
}

struct Magic {
    mime_type: &'static str,
    magic: &'static [u8],
    how: Match,
}

const fn m(mime_type: &'static str, magic: &'static [u8]) -> Magic {
    assert!(magic.len() <= BYTES_REQUIRED_FOR_MAGIC);
    Magic { mime_type, magic, how: Match::Exact }
}

const fn ci(mime_type: &'static str, magic: &'static [u8]) -> Magic {
    Magic { mime_type, magic, how: Match::CaseInsensitive }
}

const fn masked(mime_type: &'static str, magic: &'static [u8], mask: &'static [u8]) -> Magic {
    assert!(magic.len() == mask.len());
    Magic { mime_type, magic, how: Match::Masked(mask) }
}

const fn html(magic: &'static [u8]) -> Magic {
    assert!(magic[0] == b'<');
    ci(TEXT_HTML, magic)
}

pub const TEXT_PLAIN: &str = "text/plain";
pub const TEXT_HTML: &str = "text/html";
pub const OCTET_STREAM: &str = "application/octet-stream";

const MAGIC_NUMBERS: &[Magic] = &[
    // Source: HTML 5 specification
    m("application/pdf", b"%PDF-"),
    m("application/postscript", b"%!PS-Adobe-"),
    m("image/gif", b"GIF87a"),
    m("image/gif", b"GIF89a"),
    m("image/png", b"\x89PNG\x0D\x0A\x1A\x0A"),
    m("image/jpeg", b"\xFF\xD8\xFF"),
    m("image/bmp", b"BM"),
    // Source: Mozilla
    m(TEXT_PLAIN, b"#!"), // Script
    m(TEXT_PLAIN, b"%!"), // Script, similar to PS
    m(TEXT_PLAIN, b"From"),
    m(TEXT_PLAIN, b">From"),
    // Chrome specific
    m("application/x-gzip", b"\x1F\x8B\x08"),
    m("audio/x-pn-realaudio", b"\x2E\x52\x4D\x46"),
    m("video/x-ms-asf", b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C"),
    m("image/tiff", b"I I"),
    m("image/tiff", b"II*"),
    m("image/tiff", b"MM\x00*"),
    m("audio/mpeg", b"ID3"),
    m("image/webp", b"RIFF....WEBPVP"),
    m("video/webm", b"\x1A\x45\xDF\xA3"),
    m("application/zip", b"PK\x03\x04"),
    m("application/x-rar-compressed", b"Rar!\x1A\x07\x00"),
    m("application/x-msmetafile", b"\xD7\xCD\xC6\x9A"),
    m(OCTET_STREAM, b"MZ"), // EXE
                            // Flash is deliberately not sniffed here; see mime_sniffer.cc history.
];

const CFB: &str = "CFB";
const OOXML: &str = "OOXML";

const OFFICE_MAGIC_NUMBERS: &[Magic] =
    &[m(CFB, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), m(OOXML, b"PK\x03\x04")];

#[derive(Clone, Copy)]
enum OfficeDocType {
    Word,
    Excel,
    PowerPoint,
}

const OFFICE_EXTENSION_TYPES: &[(OfficeDocType, &[u8])] = &[
    (OfficeDocType::Word, b".doc"),
    (OfficeDocType::Excel, b".xls"),
    (OfficeDocType::PowerPoint, b".ppt"),
    (OfficeDocType::Word, b".docx"),
    (OfficeDocType::Excel, b".xlsx"),
    (OfficeDocType::PowerPoint, b".pptx"),
];

const EXTRA_MAGIC_NUMBERS: &[Magic] = &[
    m("image/x-xbitmap", b"#define"),
    m("image/x-icon", b"\x00\x00\x01\x00"),
    m("audio/wav", b"RIFF....WAVEfmt "),
    m("video/avi", b"RIFF....AVI LIST"),
    m("audio/ogg", b"OggS\0"),
    masked("video/mpeg", b"\x00\x00\x01\xB0", b"\xFF\xFF\xFF\xF0"),
    masked("audio/mpeg", b"\xFF\xE0", b"\xFF\xE0"),
    m("video/3gpp", b"....ftyp3g"),
    m("video/3gpp", b"....ftypavcl"),
    m("video/mp4", b"....ftyp"),
    m("video/quicktime", b"....moov"),
    m("application/x-shockwave-flash", b"CWS"),
    m("application/x-shockwave-flash", b"FWS"),
    m("video/x-flv", b"FLV"),
    m("audio/x-flac", b"fLaC"),
    // Per https://tools.ietf.org/html/rfc3267#section-8.1
    m("audio/amr", b"#!AMR\n"),
    // RAW image types.
    m("image/x-canon-cr2", b"II\x2a\x00\x10\x00\x00\x00CR"),
    m("image/x-canon-crw", b"II\x1a\x00\x00\x00HEAPCCDR"),
    m("image/x-minolta-mrw", b"\x00MRM"),
    m("image/x-olympus-orf", b"MMOR"), // big-endian
    m("image/x-olympus-orf", b"IIRO"), // little-endian
    m("image/x-olympus-orf", b"IIRS"), // little-endian
    m("image/x-fuji-raf", b"FUJIFILMCCD-RAW "),
    m("image/x-panasonic-raw", b"IIU\x00\x08\x00\x00\x00"), // Panasonic .raw
    m("image/x-panasonic-raw", b"IIU\x00\x18\x00\x00\x00"), // Panasonic .rw2
    m("image/x-phaseone-raw", b"MMMMRaw"),
    m("image/x-x3f", b"FOVb"),
];

// Our HTML sniffer differs slightly from Mozilla. For example, Mozilla will
// decide that a document that begins "<!DOCTYPE SOAP-ENV:Envelope PUBLIC " is
// HTML, but we will not.
const SNIFFABLE_TAGS: &[Magic] = &[
    // XML processing directive. Although this is not an HTML mime type, we
    // sniff for this in the HTML phase because text/xml is just as powerful as
    // HTML and we want to leverage our white space skipping technology.
    m("text/xml", b"<?xml"), // Mozilla
    // DOCTYPEs
    html(b"<!DOCTYPE html"), // HTML5 spec
    // Sniffable tags, ordered by how often they occur in sniffable documents.
    html(b"<script"), // HTML5 spec, Mozilla
    html(b"<html"),   // HTML5 spec, Mozilla
    html(b"<!--"),
    html(b"<head"),   // HTML5 spec, Mozilla
    html(b"<iframe"), // Mozilla
    html(b"<h1"),     // Mozilla
    html(b"<div"),    // Mozilla
    html(b"<font"),   // Mozilla
    html(b"<table"),  // Mozilla
    html(b"<a"),      // Mozilla
    html(b"<style"),  // Mozilla
    html(b"<title"),  // Mozilla
    html(b"<b"),      // Mozilla
    html(b"<body"),   // Mozilla
    html(b"<br"),
    html(b"<p"), // Mozilla
];

const MAGIC_XML: &[Magic] =
    &[ci("application/atom+xml", b"<feed"), ci("application/rss+xml", b"<rss")];

const BYTE_ORDER_MARKS: &[Magic] = &[
    m(TEXT_PLAIN, b"\xFE\xFF"),     // UTF-16BE
    m(TEXT_PLAIN, b"\xFF\xFE"),     // UTF-16LE
    m(TEXT_PLAIN, b"\xEF\xBB\xBF"), // UTF-8
];

// Technically, the crx magic number is just Cr24, but the bytes after that are
// a version number which changes infrequently. Including it in the sniffing
// gives us less room for error.
const CRX_MAGIC_NUMBERS: &[Magic] = &[
    m("application/x-chrome-extension", b"Cr24\x02\x00\x00\x00"),
    m("application/x-chrome-extension", b"Cr24\x03\x00\x00\x00"),
];

const WORD: &str = "application/msword";
const EXCEL: &str = "application/vnd.ms-excel";
const POWERPOINT: &str = "application/vnd.ms-powerpoint";
const WORD_OPEN_XML: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const EXCEL_OPEN_XML: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const POWERPOINT_OPEN_XML: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.presentation";

const OFFICE_MIME_TYPES: &[&str] = &[
    WORD,
    EXCEL,
    POWERPOINT,
    WORD_OPEN_XML,
    EXCEL_OPEN_XML,
    POWERPOINT_OPEN_XML,
    "application/vnd.ms-excel.sheet.macroenabled.12",
    "application/vnd.ms-word.document.macroenabled.12",
    "application/vnd.ms-powerpoint.presentation.macroenabled.12",
    "application/mspowerpoint",
    "application/msexcel",
    "application/vnd.ms-word",
    "application/vnd.ms-word.document.12",
    "application/vnd.msword",
];

fn magic_matches(content: &[u8], magic: &Magic) -> bool {
    let Some(head) = content.get(..magic.magic.len()) else {
        return false;
    };
    match magic.how {
        Match::CaseInsensitive => head
            .iter()
            .zip(magic.magic)
            .all(|(c, p)| c.to_ascii_lowercase() == p.to_ascii_lowercase()),
        Match::Exact => head.iter().zip(magic.magic).all(|(&c, &p)| p == b'.' || p == c),
        Match::Masked(mask) => {
            head.iter().zip(magic.magic).zip(mask).all(|((&c, &p), &k)| p == b'.' || p == (k & c))
        }
    }
}

/// Returns the MIME type of the first entry of `table` that `content` matches.
fn check_magic(content: &[u8], table: &[Magic]) -> Option<&'static str> {
    table.iter().find(|magic| magic_matches(content, magic)).map(|magic| magic.mime_type)
}

/// Returns the first `max` bytes of `content`, and whether there were at
/// least `max` of them.
fn truncate(content: &[u8], max: usize) -> (&[u8], bool) {
    debug_assert!(max <= MAX_BYTES_TO_SNIFF);
    if content.len() >= max {
        (&content[..max], true)
    } else {
        (content, false)
    }
}

/// Mirrors `base::TrimWhitespaceASCII(_, TRIM_LEADING)`. Unlike
/// `u8::is_ascii_whitespace`, this includes vertical tab.
fn trim_leading_whitespace(s: &[u8]) -> &[u8] {
    let n =
        s.iter().take_while(|&&c| matches!(c, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')).count();
    &s[n..]
}

fn ends_with_ignore_ascii_case(s: &[u8], suffix: &[u8]) -> bool {
    s.len() >= suffix.len() && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Tracks the sniffed type, with `None` standing for the caller's type hint,
/// and whether more content could change the answer.
struct Sniffer {
    result: Option<&'static str>,
    have_enough_content: bool,
}

impl Sniffer {
    fn truncate<'a>(&mut self, content: &'a [u8], max: usize) -> &'a [u8] {
        let (c, full) = truncate(content, max);
        self.have_enough_content &= full;
        c
    }

    fn set_if(&mut self, found: Option<&'static str>) -> bool {
        if found.is_some() {
            self.result = found;
        }
        found.is_some()
    }

    fn sniff_for_html(&mut self, content: &[u8]) -> bool {
        // For HTML, we are willing to consider up to 512 bytes. This may be
        // overly conservative as IE only considers 256.
        let content = trim_leading_whitespace(self.truncate(content, BYTES_FOR_HTML));
        // Every entry of SNIFFABLE_TAGS starts with '<'.
        content.first() == Some(&b'<') && self.set_if(check_magic(content, SNIFFABLE_TAGS))
    }

    fn sniff_for_magic_numbers(&mut self, content: &[u8]) -> bool {
        let content = self.truncate(content, BYTES_REQUIRED_FOR_MAGIC);
        self.set_if(check_magic(content, MAGIC_NUMBERS))
    }

    fn sniff_for_office_docs(&mut self, content: &[u8], url_path: &[u8]) -> bool {
        let content = self.truncate(content, BYTES_REQUIRED_FOR_OFFICE_MAGIC);
        let Some(version) = check_magic(content, OFFICE_MAGIC_NUMBERS) else {
            return false;
        };
        let Some(&(doc_type, _)) = OFFICE_EXTENSION_TYPES
            .iter()
            .find(|(_, ext)| ends_with_ignore_ascii_case(url_path, ext))
        else {
            return false;
        };
        let cfb = version == CFB;
        self.result = Some(match doc_type {
            OfficeDocType::Word if cfb => WORD,
            OfficeDocType::Excel if cfb => EXCEL,
            OfficeDocType::PowerPoint if cfb => POWERPOINT,
            OfficeDocType::Word => WORD_OPEN_XML,
            OfficeDocType::Excel => EXCEL_OPEN_XML,
            OfficeDocType::PowerPoint => POWERPOINT_OPEN_XML,
        });
        true
    }

    /// Returns true if the content appears to contain XHTML or a feed, or if
    /// it has seen a first tag that rules a feed out.
    fn sniff_xml(&mut self, content: &[u8]) -> bool {
        // We allow at most 300 bytes of content before we expect the opening
        // tag.
        let content = self.truncate(content, BYTES_FOR_XML);

        // Iterate through tag-looking offsets, skipping XML processing
        // instructions and DOCTYPEs, and decide on the first plain tag.
        const MAX_TAG_ITERATIONS: usize = 5;
        let mut pos = 0;
        let mut i = 0;
        while i < MAX_TAG_ITERATIONS && pos < content.len() {
            let Some(off) = content[pos..].iter().position(|&c| c == b'<') else {
                return false;
            };
            pos += off;
            let current = &content[pos..];
            let starts_with =
                |p: &[u8]| current.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
            if starts_with(b"<?xml") || starts_with(b"<!DOCTYPE") {
                pos += 1;
                i += 1;
                continue;
            }
            self.set_if(check_magic(current, MAGIC_XML));
            // Either a feed, or an initial tag that rules a feed out.
            return true;
        }
        // We iterated too far without finding a start tag. If we have more
        // content to look at, more bytes from the network won't change our
        // mind.
        pos < content.len()
    }

    /// Returns true and sets the result to application/octet-stream if the
    /// content appears to be binary. Otherwise returns false and sets
    /// text/plain.
    fn sniff_binary(&mut self, content: &[u8]) -> bool {
        // Side with Firefox, with a buffer small enough to fit in one packet
        // yet large enough for binary formats that start with ASCII
        // (crbug.com/15314).
        let (content, is_truncated) = truncate(content, MAX_BYTES_TO_SNIFF);
        if check_magic(content, BYTE_ORDER_MARKS).is_some() {
            // With a BOM, we think the buffer is not binary.
            self.result = Some(TEXT_PLAIN);
            return false;
        }
        if looks_like_binary(content) {
            self.result = Some(OCTET_STREAM);
            return true;
        }
        // No evidence either way. Default to non-binary; if truncated, a
        // binary-looking byte could still be in the rest.
        self.have_enough_content &= is_truncated;
        self.result = Some(TEXT_PLAIN);
        false
    }

    fn sniff_crx(&mut self, content: &[u8], url_path: &[u8]) -> bool {
        // Only consider files that have the extension ".crx".
        if !url_path.ends_with(b".crx") {
            return false;
        }
        let content = self.truncate(content, BYTES_REQUIRED_FOR_MAGIC);
        self.set_if(check_magic(content, CRX_MAGIC_NUMBERS))
    }
}

pub fn is_office_type(mime_type: &[u8]) -> bool {
    // Every entry starts with "application/"; most hints don't.
    mime_type.starts_with(b"application/")
        && OFFICE_MIME_TYPES.iter().any(|t| t.as_bytes() == mime_type)
}

pub fn is_unknown_mime_type(mime_type: &[u8]) -> bool {
    // Empty types are as unknown as they get; unknown/unknown and
    // application/unknown are popular and uninformative; Firefox rejects */*
    // and any type without a slash.
    matches!(mime_type, b"" | b"unknown/unknown" | b"application/unknown" | b"*/*")
        || !mime_type.contains(&b'/')
}

/// The part of `net::ShouldSniffMimeType` that depends on the MIME type
/// alone. The caller checks the URL scheme and `X-Content-Type-Options`.
pub fn is_sniffable_mime_type(mime_type: &[u8]) -> bool {
    // text/plain: many servers are misconfigured to send it for anything.
    // application/octet-stream: for application/x-chrome-extension only.
    // text/xml, application/xml: XHTML and feeds are often served as these.
    matches!(
        mime_type,
        b"text/plain" | b"application/octet-stream" | b"text/xml" | b"application/xml"
    ) || is_office_type(mime_type)
        || is_unknown_mime_type(mime_type)
}

/// The outcome of `sniff_mime_type`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sniffed {
    /// The sniffed MIME type, or `None` to keep the caller's type hint.
    pub mime_type: Option<&'static str>,
    /// False if more content could change `mime_type`.
    pub have_enough_content: bool,
}

/// Mirrors `net::SniffMimeType`. `url_is_file` and `url_path` are
/// `url.SchemeIsFile()` and `url.path()`.
pub fn sniff_mime_type(
    content: &[u8],
    url_is_file: bool,
    url_path: &[u8],
    type_hint: &[u8],
    force_sniff_file_url_for_html: bool,
) -> Sniffed {
    let mut s = Sniffer { result: None, have_enough_content: true };
    let enough = sniff_mime_type_impl(
        &mut s,
        content,
        url_is_file,
        url_path,
        type_hint,
        force_sniff_file_url_for_html,
    );
    Sniffed { mime_type: s.result, have_enough_content: enough }
}

fn sniff_mime_type_impl(
    s: &mut Sniffer,
    content: &[u8],
    url_is_file: bool,
    url_path: &[u8],
    type_hint: &[u8],
    force_sniff_file_url_for_html: bool,
) -> bool {
    // With an Office MIME type, only check that it is a valid Office file:
    // that is the only reason such files are sniffed.
    if is_office_type(type_hint) {
        let (content, full) = truncate(content, BYTES_REQUIRED_FOR_OFFICE_MAGIC);
        if !full {
            return false;
        }
        if check_magic(content, OFFICE_MAGIC_NUMBERS).is_none() {
            s.result = Some(OCTET_STREAM);
        }
        return true;
    }

    let hint_is_unknown = is_unknown_mime_type(type_hint);

    // Sniff HTML only if the server gave no useful type, and, for file URLs,
    // only when asked to.
    if hint_is_unknown
        && (!url_is_file || force_sniff_file_url_for_html)
        && s.sniff_for_html(content)
    {
        return true;
    }

    // Sniff for binary only when the type is unknown or text/plain (the
    // default on some misconfigured servers).
    let hint_is_text_plain = type_hint == TEXT_PLAIN.as_bytes();
    if (hint_is_unknown || hint_is_text_plain) && !s.sniff_binary(content) && hint_is_text_plain {
        // text/plain that doesn't look binary: trust it.
        return s.have_enough_content;
    }

    // For plain XML, only look for a feed.
    if type_hint == b"text/xml" || type_hint == b"application/xml" {
        return s.sniff_xml(content) || s.have_enough_content;
    }

    // CRX has a tighter, special algorithm.
    if s.sniff_crx(content, url_path) {
        return true;
    }

    // Before general magic numbers, because OOXML and zip share one.
    if s.sniff_for_office_docs(content, url_path) {
        return true;
    }

    // No magic number sniffing for application/octet-stream.
    if type_hint == OCTET_STREAM.as_bytes() {
        return s.have_enough_content;
    }

    s.sniff_for_magic_numbers(content) || s.have_enough_content
}

/// Mirrors `net::SniffMimeTypeFromLocalData`.
pub fn sniff_mime_type_from_local_data(content: &[u8]) -> Option<&'static str> {
    check_magic(content, EXTRA_MAGIC_NUMBERS).or_else(|| check_magic(content, MAGIC_NUMBERS))
}

/// Mirrors `net::LooksLikeBinary`. The binary bytes are those of
/// https://mimesniff.spec.whatwg.org/#binary-data-byte: every byte below 0x20
/// except TAB, LF, FF, CR and ESC.
pub fn looks_like_binary(content: &[u8]) -> bool {
    // Plain byte comparisons with no early exit inside a chunk let the
    // compiler vectorize this; text, the common case, is scanned in full.
    #[inline(always)]
    fn is_binary(b: u8) -> bool {
        (b < 0x20) & (b != b'\t') & (b != b'\n') & (b != 0x0C) & (b != b'\r') & (b != 0x1B)
    }
    let mut chunks = content.chunks_exact(32);
    for chunk in &mut chunks {
        if chunk.iter().fold(false, |acc, &b| acc | is_binary(b)) {
            return true;
        }
    }
    chunks.remainder().iter().any(|&b| is_binary(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sniff(content: &[u8], url: &str, hint: &str) -> (String, bool) {
        sniff_full(content, url, hint, false)
    }

    /// `url` is "scheme:path"-ish: "file:" marks a file URL, the rest is the
    /// path.
    fn sniff_full(content: &[u8], url: &str, hint: &str, force: bool) -> (String, bool) {
        let (is_file, path) = match url.strip_prefix("file://") {
            Some(p) => (true, p),
            None => (
                false,
                url.split_once("://").map_or("", |(_, r)| r.find('/').map_or("/", |i| &r[i..])),
            ),
        };
        let r = sniff_mime_type(content, is_file, path.as_bytes(), hint.as_bytes(), force);
        (r.mime_type.unwrap_or(hint).to_string(), r.have_enough_content)
    }

    fn ty(content: &[u8], url: &str, hint: &str) -> String {
        sniff(content, url, hint).0
    }

    #[test]
    fn boundary_conditions() {
        assert_eq!(
            sniff(b"", "http://www.example.com/foo", "text/plain"),
            ("text/plain".into(), false)
        );
        assert_eq!(ty(b"", "http://www.example.com/foo", ""), "text/plain");
        assert_eq!(ty(b"a", "http://www.example.com/foo", "text/plain"), "text/plain");
        assert_eq!(ty(b"\x01", "http://www.example.com/foo", ""), "application/octet-stream");
    }

    #[test]
    fn basic_sniffing() {
        let u = "http://www.example.com/";
        assert_eq!(ty(b"<!DOCTYPE html PUBLIC", u, "text/html"), "text/html");
        assert_eq!(ty(b"<HtMl><Body></body></htMl>", u, ""), "text/html");
        assert_eq!(ty(b"<!DOCTYPE html PUBLIC", u, "mime/type"), "mime/type");
        assert_eq!(ty(b"GIF89a\x1F\x83\x94", u, "image/gif"), "image/gif");
        assert_eq!(ty(b"Gif87a hello", u, ""), "text/plain");
        assert_eq!(ty(b"#!/bin/sh\necho hello", u, ""), "text/plain");
        assert_eq!(ty(b"%PDF-1.2\x0D\x0A\x31", u, ""), "application/pdf");
        assert_eq!(
            ty(b"MZ\x90\x00\x03\x00", u, "application/octet-stream"),
            "application/octet-stream"
        );
        assert_eq!(ty(b"MZ\x90\x00\x03\x00", u, ""), "application/octet-stream");
        assert_eq!(ty(b"  \t\n\x0B\x0C\r<script>", u, ""), "text/html");
        assert_eq!(ty(b"<?xml version", u, "unknown/unknown"), "text/xml");
    }

    #[test]
    fn webp_and_masked() {
        assert_eq!(ty(b"RIFF\x00\x00\x00\x00WEBPVP", "http://e.com/", ""), "image/webp");
        assert_eq!(
            ty(b"RIFF\x00\x00\x00\x00WEBPVQ", "http://e.com/", ""),
            "application/octet-stream"
        );
        assert_eq!(sniff_mime_type_from_local_data(b"\x00\x00\x01\xB7"), Some("video/mpeg"));
        assert_eq!(sniff_mime_type_from_local_data(b"\x00\x00\x01\xC0"), None);
        assert_eq!(sniff_mime_type_from_local_data(b"\xFF\xF3"), Some("audio/mpeg"));
        assert_eq!(sniff_mime_type_from_local_data(b"\x00\x00\x00\x20ftypisom"), Some("video/mp4"));
        assert_eq!(sniff_mime_type_from_local_data(b"%PDF-1.4"), Some("application/pdf"));
        assert_eq!(sniff_mime_type_from_local_data(b"#!AMR\n"), Some("audio/amr"));
    }

    #[test]
    fn canon_cr2() {
        // The C++ table had "...\x00CR", which C++ reads as "...\x0CR"
        // (hex escapes are greedy), so real CR2 files were sniffed as TIFF.
        assert_eq!(
            sniff_mime_type_from_local_data(b"II*\x00\x10\x00\x00\x00CR\x02\x00"),
            Some("image/x-canon-cr2")
        );
        assert_eq!(
            sniff_mime_type_from_local_data(b"II*\x00\x10\x00\x00\x0CR"),
            Some("image/tiff")
        );
    }

    #[test]
    fn chrome_extensions() {
        let crx = b"Cr24\x02\x00\x00\x00";
        assert_eq!(ty(crx, "http://www.example.com/ext.crx", ""), "application/x-chrome-extension");
        assert_eq!(
            ty(crx, "http://www.example.com/ext.crx", "application/octet-stream"),
            "application/x-chrome-extension"
        );
        assert_eq!(
            ty(crx, "http://www.example.com/ext.CRX", "application/octet-stream"),
            "application/octet-stream"
        );
        assert_eq!(
            ty(b"Cr24\x03\x00\x00\x00", "http://www.example.com/ext.crx", "text/plain"),
            "application/x-chrome-extension"
        );
        assert_eq!(
            ty(crx, "http://www.example.com/ext.zip", "application/octet-stream"),
            "application/octet-stream"
        );
    }

    #[test]
    fn office() {
        let cfb = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
        let zip = b"PK\x03\x04xxxx";
        assert_eq!(ty(cfb, "http://e.com/a.doc", ""), WORD);
        assert_eq!(ty(cfb, "http://e.com/a.XLS", ""), EXCEL);
        assert_eq!(ty(cfb, "http://e.com/a.ppt", ""), POWERPOINT);
        assert_eq!(ty(zip, "http://e.com/a.docx", ""), WORD_OPEN_XML);
        assert_eq!(ty(zip, "http://e.com/a.XLSX", "application/octet-stream"), EXCEL_OPEN_XML);
        assert_eq!(ty(zip, "http://e.com/a.pptx", ""), POWERPOINT_OPEN_XML);
        assert_eq!(ty(zip, "http://e.com/a.zip", ""), "application/zip");
        // Office hint, invalid content.
        assert_eq!(
            sniff(b"12345678", "http://e.com/a.doc", WORD),
            ("application/octet-stream".into(), true)
        );
        assert_eq!(sniff(cfb, "http://e.com/a", WORD), (WORD.into(), true));
        assert_eq!(sniff(b"1234567", "http://e.com/a", WORD), (WORD.into(), false));
    }

    #[test]
    fn xml() {
        let u = "http://e.com/";
        assert_eq!(ty(b"<?xml?><feed", u, "text/xml"), "application/atom+xml");
        assert_eq!(ty(b"<?xml?><!DOCTYPE x><RSS", u, "application/xml"), "application/rss+xml");
        assert_eq!(sniff(b"<?xml?><html", u, "text/xml"), ("text/xml".into(), true));
        assert_eq!(sniff(b"no tags", u, "text/xml"), ("text/xml".into(), false));
        assert_eq!(
            sniff(b"<?xml<?xml<?xml<?xml<?xml<feed", u, "text/xml"),
            ("text/xml".into(), true)
        );
        // Five skipped declarations with content left over: more bytes won't help.
        assert_eq!(sniff(b"<?xml<?xml<?xml<?xml<?xml", u, "text/xml"), ("text/xml".into(), true));
    }

    #[test]
    fn file_urls() {
        let html = b"<html><body>";
        assert_eq!(sniff_full(html, "file:///a", "", false).0, "text/plain");
        assert_eq!(sniff_full(html, "file:///a", "", true).0, "text/html");
        assert_eq!(sniff_full(html, "http://e.com/a", "", false).0, "text/html");
    }

    #[test]
    fn bom_and_binary() {
        let mut v = b"\xEF\xBB\xBF".to_vec();
        v.extend([1u8; 10]);
        assert_eq!(ty(&v, "http://e.com/", ""), "text/plain");
        assert_eq!(ty(b"\x1B[1m", "http://e.com/", ""), "text/plain");
        let long = vec![b'a'; 2000];
        assert_eq!(sniff(&long, "http://e.com/", "text/plain"), ("text/plain".into(), true));
        assert_eq!(
            sniff(&long[..1023], "http://e.com/", "text/plain"),
            ("text/plain".into(), false)
        );
    }

    #[test]
    fn looks_like_binary_bytes() {
        for b in 0u8..=255 {
            let expected = b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B);
            assert_eq!(looks_like_binary(&[b]), expected, "byte {b:#x}");
        }
    }

    #[test]
    fn type_classes() {
        assert!(is_unknown_mime_type(b""));
        assert!(is_unknown_mime_type(b"*/*"));
        assert!(is_unknown_mime_type(b"noslash"));
        assert!(!is_unknown_mime_type(b"text/html"));
        assert!(is_sniffable_mime_type(b"text/plain"));
        assert!(is_sniffable_mime_type(b"application/vnd.msword"));
        assert!(!is_sniffable_mime_type(b"text/html"));
        assert!(!is_sniffable_mime_type(b"TEXT/PLAIN"));
    }
}
