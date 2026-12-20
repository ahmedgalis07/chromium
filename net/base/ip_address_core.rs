// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust implementation of the logic behind `net/base/ip_address.h`.
//!
//! This module has no FFI dependencies. Addresses are byte slices in network
//! order: 4 bytes for IPv4, 16 for IPv6, and any other length is "invalid"
//! (an empty or Bluetooth-sized `IPAddress`), exactly as in the C++ class.
//! Nothing here allocates; every output goes into a caller-provided buffer.

pub const IPV4_SIZE: usize = 4;
pub const IPV6_SIZE: usize = 16;

/// Longest output of [`format_ip_with_port`]: `[` + 39-char IPv6 + `]:65535`.
pub const MAX_FORMATTED_WITH_PORT_LEN: usize = 1 + 39 + 2 + 5;

/// The prefix for IPv6 mapped IPv4 addresses.
/// https://tools.ietf.org/html/rfc4291#section-2.5.5.2
const IPV4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

// ---------------------------------------------------------------------------
// Parsing. Mirrors url::IPv4AddressToNumber() and url::IPv6AddressToNumber()
// (url/url_canon_ip.h), which net::IPAddress::AssignFromIPLiteral() uses.
// ---------------------------------------------------------------------------

/// Result of parsing a dotted IPv4 host, as `url::CanonHostInfo::Family`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V4 {
    /// Could not possibly be an IPv4 address.
    Neutral,
    /// Looked like an IPv4 address, but is invalid (e.g. overflow).
    Broken,
    /// Valid; holds the number of dotted components (1 to 4).
    Ok(u8),
}

/// Characters allowed in a dotted IPv4 literal (`url::IsIPv4Char`).
#[inline]
fn is_ipv4_char(c: u8) -> bool {
    matches!(c, b'.' | b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b'x' | b'X')
}

#[inline]
fn hex_value(c: u8) -> Option<u32> {
    (c as char).to_digit(16)
}

/// Converts one IPv4 component to a number (`url::IPv4ComponentToNumber`).
/// `Err(true)` is BROKEN, `Err(false)` is NEUTRAL.
fn ipv4_component_to_number(component: &[u8]) -> Result<u32, bool> {
    if component.is_empty() {
        return Err(false);
    }
    let (radix, mut start) = match component {
        [b'0'] => (10, 0),
        [b'0', b'x' | b'X', ..] => (16, 2),
        [b'0', ..] => (8, 1),
        _ => (10, 0),
    };
    // Leading zeros carry no value.
    while start < component.len() && component[start] == b'0' {
        start += 1;
    }

    let mut value: u64 = 0;
    let mut broken_octal = false;
    for &c in &component[start..] {
        let digit = match hex_value(c) {
            Some(d) if d < radix => d,
            // A decimal digit that is too big for the base: only an all-digit
            // component with a leading 0 gets here, and it is "broken octal".
            Some(_) if c.is_ascii_digit() => {
                broken_octal = true;
                0
            }
            _ => return Err(false),
        };
        // Saturate above 32 bits; we must still validate the remaining chars.
        if value <= u64::from(u32::MAX) {
            value = value * u64::from(radix) + u64::from(digit);
        }
    }
    if broken_octal || value > u64::from(u32::MAX) {
        return Err(true);
    }
    Ok(value as u32)
}

/// Parses a dotted IPv4 host into `out` (`url::IPv4AddressToNumber`).
/// `out` may be written to even on failure.
fn ipv4_to_number(host: &[u8], out: &mut [u8; 4]) -> V4 {
    let host = host.strip_suffix(b".").unwrap_or(host);
    if host.is_empty() {
        return V4::Neutral;
    }

    // Components are read back to front, so `values[0]` is the last one. A
    // non-numeric last component means "not IPv4 at all" (NEUTRAL); anywhere
    // else it means BROKEN.
    let mut values = [0u32; 4];
    let mut count = 0usize;
    for component in host.rsplit(|&c| c == b'.') {
        if count == 4 {
            return V4::Broken;
        }
        match ipv4_component_to_number(component) {
            Ok(v) => values[count] = v,
            Err(false) if count == 0 => return V4::Neutral,
            Err(_) => return V4::Broken,
        }
        count += 1;
    }

    // All but the last component must fit in a byte.
    for i in (1..count).rev() {
        let Ok(b) = u8::try_from(values[i]) else {
            return V4::Broken;
        };
        out[count - 1 - i] = b;
    }
    // The last component fills the remaining bytes.
    let last = values[0];
    let tail_bytes = 5 - count;
    if tail_bytes < 4 && last >> (8 * tail_bytes) != 0 {
        return V4::Broken;
    }
    let be = last.to_be_bytes();
    out[count - 1..].copy_from_slice(&be[4 - tail_bytes..]);
    V4::Ok(count as u8)
}

/// Parses an IPv6 literal without brackets (`url::IPv6AddressToNumber` minus
/// the bracket check). `out` may be written to even on failure.
fn ipv6_to_number(host: &[u8], out: &mut [u8; 16]) -> bool {
    if host.is_empty() {
        return false;
    }
    let end = host.len();

    // Up to 8 hex components, as (begin, len), and where "::" sits.
    let mut hex = [(0usize, 0usize); 8];
    let mut num_hex = 0usize;
    let mut contraction: Option<usize> = None;
    let mut ipv4_begin: Option<usize> = None;
    let mut component_begin = 0usize;

    let mut i = 0usize;
    loop {
        let is_colon = i < end && host[i] == b':';
        let is_contraction = is_colon && i + 1 < end && host[i + 1] == b':';

        if is_colon || i == end {
            let len = i - component_begin;
            if len > 4 {
                return false;
            }
            if len == 0 {
                // Empty components are only allowed for a leading "::" or a
                // trailing one.
                let leading = is_contraction && i == 0;
                let trailing = i == end && contraction == Some(num_hex);
                if !(leading || trailing) {
                    return false;
                }
            } else {
                if num_hex == 8 {
                    return false;
                }
                hex[num_hex] = (component_begin, len);
                num_hex += 1;
            }
        }

        if i == end {
            break;
        }

        if is_contraction {
            if contraction.is_some() {
                return false;
            }
            contraction = Some(num_hex);
            i += 1;
        }

        if is_colon {
            component_begin = i + 1;
        } else {
            let c = host[i];
            if !c.is_ascii_hexdigit() {
                // The rest must be an embedded dotted IPv4 address.
                if c < 0x80 && is_ipv4_char(c) {
                    ipv4_begin = Some(component_begin);
                    break;
                }
                return false;
            }
        }
        i += 1;
    }

    // Check that the parts add up to 128 bits and size the contraction.
    let fixed_bytes = num_hex * 2 + if ipv4_begin.is_some() { 4 } else { 0 };
    let contraction_bytes = match contraction {
        Some(_) => 16usize.saturating_sub(fixed_bytes).max(2),
        None => 0,
    };
    if fixed_bytes + contraction_bytes != 16 {
        return false;
    }

    let mut pos = 0usize;
    for (idx, &(begin, len)) in hex[..num_hex].iter().enumerate() {
        if contraction == Some(idx) {
            out[pos..pos + contraction_bytes].fill(0);
            pos += contraction_bytes;
        }
        let v = host[begin..begin + len]
            .iter()
            .fold(0u16, |acc, &c| (acc << 4) | hex_value(c).unwrap_or(0) as u16);
        out[pos..pos + 2].copy_from_slice(&v.to_be_bytes());
        pos += 2;
    }
    if contraction == Some(num_hex) {
        out[pos..pos + contraction_bytes].fill(0);
        pos += contraction_bytes;
    }

    if let Some(begin) = ipv4_begin {
        // The URL standard requires exactly 4 parts and no terminal dot.
        // https://url.spec.whatwg.org/#concept-ipv6-parser
        let v4 = &host[begin..];
        if v4.last() == Some(&b'.') {
            return false;
        }
        let mut b = [0u8; 4];
        if ipv4_to_number(v4, &mut b) != V4::Ok(4) {
            return false;
        }
        out[pos..pos + 4].copy_from_slice(&b);
    }
    true
}

/// Parses an IPv4 or IPv6 literal, as `IPAddress::AssignFromIPLiteral()`.
/// IPv6 literals have no brackets. Returns the address length (4 or 16), or
/// `None` if `literal` is not a valid IP literal.
pub fn parse_ip_literal(literal: &[u8], out: &mut [u8; 16]) -> Option<usize> {
    if literal.contains(&b':') {
        return ipv6_to_number(literal, out).then_some(IPV6_SIZE);
    }
    let mut v4 = [0u8; 4];
    match ipv4_to_number(literal, &mut v4) {
        V4::Ok(_) => {
            out[..4].copy_from_slice(&v4);
            Some(IPV4_SIZE)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Formatting. Mirrors url::AppendIPv4Address() / url::AppendIPv6Address().
// ---------------------------------------------------------------------------

/// Small fixed-capacity writer; the buffers are always large enough.
struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Writer<'_> {
    #[inline]
    fn push(&mut self, c: u8) {
        self.buf[self.len] = c;
        self.len += 1;
    }

    fn push_dec(&mut self, v: u32) {
        let mut tmp = [0u8; 10];
        let mut n = tmp.len();
        let mut v = v;
        loop {
            n -= 1;
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for &c in &tmp[n..] {
            self.push(c);
        }
    }

    fn push_hex(&mut self, v: u16) {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut started = false;
        for shift in [12u32, 8, 4, 0] {
            let d = (v >> shift) & 0xf;
            if d != 0 || started || shift == 0 {
                started = true;
                self.push(DIGITS[d as usize]);
            }
        }
    }
}

fn write_ipv4(addr: &[u8], w: &mut Writer<'_>) {
    for (i, &b) in addr[..4].iter().enumerate() {
        if i != 0 {
            w.push(b'.');
        }
        w.push_dec(u32::from(b));
    }
}

/// Finds the longest run of zero 16-bit groups (at least 2 groups; the first
/// wins ties) and returns it as a group range.
fn ipv6_contraction(groups: &[u16; 8]) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < 8 {
        if groups[i] != 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < 8 && groups[i] == 0 {
            i += 1;
        }
        let len = i - start;
        if len > 1 && best.is_none_or(|(_, l)| len > l) {
            best = Some((start, len));
        }
    }
    best
}

fn write_ipv6(addr: &[u8], w: &mut Writer<'_>) {
    let mut groups = [0u16; 8];
    for (g, pair) in groups.iter_mut().zip(addr[..16].chunks_exact(2)) {
        *g = u16::from_be_bytes([pair[0], pair[1]]);
    }
    let contraction = ipv6_contraction(&groups);
    let mut i = 0;
    while i < 8 {
        if let Some((start, len)) = contraction
            && i == start
        {
            if i == 0 {
                w.push(b':');
            }
            w.push(b':');
            i += len;
            continue;
        }
        w.push_hex(groups[i]);
        i += 1;
        if i < 8 {
            w.push(b':');
        }
    }
}

/// Writes the canonical text form of `addr` (`IPAddress::ToString()`) into
/// `out`, which must hold at least 39 bytes. Invalid addresses write nothing.
/// Returns the number of bytes written.
pub fn format_ip(addr: &[u8], out: &mut [u8]) -> usize {
    let mut w = Writer { buf: out, len: 0 };
    match addr.len() {
        IPV4_SIZE => write_ipv4(addr, &mut w),
        IPV6_SIZE => write_ipv6(addr, &mut w),
        _ => {}
    }
    w.len
}

/// As `IPAddressToStringWithPort()`: "a.b.c.d:port" or "[v6]:port", nothing
/// for an invalid address. `out` must hold [`MAX_FORMATTED_WITH_PORT_LEN`].
pub fn format_ip_with_port(addr: &[u8], port: u16, out: &mut [u8]) -> usize {
    let mut w = Writer { buf: out, len: 0 };
    match addr.len() {
        IPV4_SIZE => write_ipv4(addr, &mut w),
        IPV6_SIZE => {
            w.push(b'[');
            write_ipv6(addr, &mut w);
            w.push(b']');
        }
        _ => return 0,
    }
    w.push(b':');
    w.push_dec(u32::from(port));
    w.len
}

// ---------------------------------------------------------------------------
// Classification.
// ---------------------------------------------------------------------------

/// True if the first `bits` bits of `addr` and `prefix` are equal. Both must
/// be at least `bits` long.
fn prefix_matches(addr: &[u8], prefix: &[u8], bits: usize) -> bool {
    let whole = bits / 8;
    if addr[..whole] != prefix[..whole] {
        return false;
    }
    let rem = bits % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rem);
    (addr[whole] & mask) == (prefix[whole] & mask)
}

pub fn is_ipv4_mapped_ipv6(addr: &[u8]) -> bool {
    addr.len() == IPV6_SIZE && addr.starts_with(&IPV4_MAPPED_PREFIX)
}

/// Reserved IPv4 ranges, as (address as u32, prefix length). Some ranges are
/// consolidated. Sources:
/// www.iana.org/assignments/ipv4-address-space/ipv4-address-space.xhtml
/// www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml
const RESERVED_IPV4: [(u32, u32); 14] = [
    (0x0000_0000, 8),  // 0.0.0.0/8
    (0x0a00_0000, 8),  // 10.0.0.0/8
    (0x6440_0000, 10), // 100.64.0.0/10
    (0x7f00_0000, 8),  // 127.0.0.0/8
    (0xa9fe_0000, 16), // 169.254.0.0/16
    (0xac10_0000, 12), // 172.16.0.0/12
    (0xc000_0000, 24), // 192.0.0.0/24
    (0xc000_0200, 24), // 192.0.2.0/24
    (0xc058_6300, 24), // 192.88.99.0/24
    (0xc0a8_0000, 16), // 192.168.0.0/16
    (0xc612_0000, 15), // 198.18.0.0/15
    (0xc633_6400, 24), // 198.51.100.0/24
    (0xcb00_7100, 24), // 203.0.113.0/24
    (0xe000_0000, 3),  // 224.0.0.0/3
];

fn is_publicly_routable_ipv4(v4: [u8; 4]) -> bool {
    let a = u32::from_be_bytes(v4);
    !RESERVED_IPV4.iter().any(|&(net, bits)| (a ^ net) >> (32 - bits) == 0)
}

/// `IPAddress::IsPubliclyRoutable()`: true unless `addr` is in a range IANA
/// reserved for local networks. Invalid addresses count as routable.
pub fn is_publicly_routable(addr: &[u8]) -> bool {
    match addr.len() {
        IPV4_SIZE => is_publicly_routable_ipv4([addr[0], addr[1], addr[2], addr[3]]),
        IPV6_SIZE => {
            // Allowlist: 2000::/3 (global unicast) and ff00::/8 (multicast).
            if addr[0] & 0xe0 == 0x20 || addr[0] == 0xff {
                return true;
            }
            is_ipv4_mapped_ipv6(addr)
                && is_publicly_routable_ipv4([addr[12], addr[13], addr[14], addr[15]])
        }
        _ => true,
    }
}

pub fn is_multicast(addr: &[u8]) -> bool {
    match addr.len() {
        // 224.0.0.0/4
        IPV4_SIZE => (224..=239).contains(&addr[0]),
        // [::ffff:224.0.0.0]/100, then [ff00::]/8
        IPV6_SIZE if is_ipv4_mapped_ipv6(addr) => (224..=239).contains(&addr[12]),
        IPV6_SIZE => addr[0] == 0xff,
        _ => false,
    }
}

/// True for a non-empty all-zero address (of any length, as in C++).
pub fn is_zero(addr: &[u8]) -> bool {
    !addr.is_empty() && addr.iter().all(|&b| b == 0)
}

pub fn is_loopback(addr: &[u8]) -> bool {
    match addr.len() {
        // 127.0.0.0/8
        IPV4_SIZE => addr[0] == 127,
        // ::1
        IPV6_SIZE => addr[..15].iter().all(|&b| b == 0) && addr[15] == 1,
        _ => false,
    }
}

pub fn is_link_local(addr: &[u8]) -> bool {
    match addr.len() {
        // 169.254.0.0/16
        IPV4_SIZE => addr[0] == 169 && addr[1] == 254,
        // [::ffff:169.254.0.0]/112
        IPV6_SIZE if is_ipv4_mapped_ipv6(addr) => addr[12] == 169 && addr[13] == 254,
        // [fe80::]/10
        IPV6_SIZE => addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80,
        _ => false,
    }
}

/// [fc00::]/7
pub fn is_unique_local_ipv6(addr: &[u8]) -> bool {
    addr.len() == IPV6_SIZE && (addr[0] & 0xfe) == 0xfc
}

// ---------------------------------------------------------------------------
// Masks and prefixes.
// ---------------------------------------------------------------------------

/// Writes a mask of `prefix_bits` leading one bits into `out[..len]`, as
/// `IPAddress::CreateIPv4Mask()`/`CreateIPv6Mask()`. Returns false, writing
/// nothing, if `len` is not 4 or 16 or `prefix_bits` is too large.
pub fn create_mask(prefix_bits: usize, len: usize, out: &mut [u8]) -> bool {
    if (len != IPV4_SIZE && len != IPV6_SIZE) || prefix_bits > len * 8 {
        return false;
    }
    let whole = prefix_bits / 8;
    let out = &mut out[..len];
    out[..whole].fill(0xff);
    out[whole..].fill(0);
    let rem = prefix_bits % 8;
    if rem != 0 {
        out[whole] = 0xffu8 << (8 - rem);
    }
    true
}

/// `IPAddressMatchesPrefix()`. Both addresses must be valid (4 or 16 bytes)
/// and `prefix_bits` at most `prefix.len() * 8`; the C++ caller CHECKs that.
/// An IPv4/IPv6 mismatch compares the IPv4 side as IPv4-mapped IPv6.
pub fn matches_prefix(addr: &[u8], prefix: &[u8], prefix_bits: usize) -> bool {
    if addr.len() == prefix.len() {
        return prefix_matches(addr, prefix, prefix_bits);
    }
    if addr.len() == IPV4_SIZE {
        // `prefix` is IPv6: compare against ::ffff:a.b.c.d.
        let mapped = map_ipv4(addr);
        return prefix_matches(&mapped, prefix, prefix_bits);
    }
    // `addr` is IPv6, `prefix` IPv4: the 96-bit mapped prefix is implied.
    let mapped = map_ipv4(prefix);
    prefix_matches(addr, &mapped, 96 + prefix_bits)
}

fn map_ipv4(v4: &[u8]) -> [u8; 16] {
    let mut m = [0u8; 16];
    m[..12].copy_from_slice(&IPV4_MAPPED_PREFIX);
    m[12..].copy_from_slice(&v4[..4]);
    m
}

/// Number of leading bits `a` and `b` share. They must have equal lengths.
pub fn common_prefix_length(a: &[u8], b: &[u8]) -> usize {
    for (i, (&x, &y)) in a.iter().zip(b).enumerate() {
        let diff = x ^ y;
        if diff != 0 {
            return i * 8 + diff.leading_zeros() as usize;
        }
    }
    a.len() * 8
}

/// Number of leading one bits in `mask`.
pub fn mask_prefix_length(mask: &[u8]) -> usize {
    common_prefix_length(mask, &[0xff; 16][..mask.len().min(16)])
}

// ---------------------------------------------------------------------------
// CIDR and URL hostname parsing.
// ---------------------------------------------------------------------------

/// Trims `base::kWhitespaceASCII` from both ends.
fn trim_ascii_whitespace(s: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(c, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ');
    let start = s.iter().position(|c| !ws(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|c| !ws(c)).map_or(start, |e| e + 1);
    &s[start..end]
}

/// `net::ParseUint32(s, ParseIntFormat::NON_NEGATIVE)`: one or more ASCII
/// digits (leading zeros allowed) with no sign, and no overflow.
fn parse_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut v: u32 = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u32::from(c - b'0'))?;
    }
    Some(v)
}

/// Splits `s` into exactly two whitespace-trimmed parts around a single '/'.
fn split_cidr(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let slash = s.iter().position(|&c| c == b'/')?;
    let (ip, rest) = (&s[..slash], &s[slash + 1..]);
    if rest.contains(&b'/') {
        return None;
    }
    Some((trim_ascii_whitespace(ip), trim_ascii_whitespace(rest)))
}

/// The prefix length if `bits` is a valid prefix length for an address of
/// `addr_len` bytes.
fn check_prefix(addr_len: usize, bits: &[u8]) -> Option<usize> {
    let n = parse_u32(bits)? as usize;
    (n <= addr_len * 8).then_some(n)
}

/// Outcome of [`parse_cidr_block`], which the C++ wrapper needs in full to
/// reproduce `ParseCIDRBlock()`'s side effects on its `ip_address` argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cidr {
    /// Not of the form "<ip>/<bits>": `ip_address` is left untouched.
    BadFormat,
    /// The address failed to parse: `ip_address` becomes empty.
    BadAddress,
    /// The address parsed (it is in `out`) but the prefix length did not.
    BadPrefix(usize),
    /// Success: address length and prefix length.
    Ok(usize, usize),
}

/// `ParseCIDRBlock()`: "<IPv4-literal>/<bits>" or "<IPv6-literal>/<bits>".
pub fn parse_cidr_block(literal: &[u8], out: &mut [u8; 16]) -> Cidr {
    let Some((ip, bits)) = split_cidr(literal) else {
        return Cidr::BadFormat;
    };
    let Some(len) = parse_ip_literal(ip, out) else {
        return Cidr::BadAddress;
    };
    match check_prefix(len, bits) {
        Some(n) => Cidr::Ok(len, n),
        None => Cidr::BadPrefix(len),
    }
}

/// Outcome of [`parse_url_hostname`]: the address length written to `out`
/// (0 if the literal did not parse), and whether the call succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hostname {
    pub len: usize,
    pub ok: bool,
}

/// `ParseURLHostnameToAddress()`: "[<IPv6-literal>]" or "<IPv4-literal>".
/// As in C++, a literal of the wrong family is still written to `out`.
pub fn parse_url_hostname(hostname: &[u8], out: &mut [u8; 16]) -> Hostname {
    let (literal, want) = match hostname {
        [b'[', inner @ .., b']'] => (inner, IPV6_SIZE),
        _ => (hostname, IPV4_SIZE),
    };
    let len = parse_ip_literal(literal, out).unwrap_or(0);
    Hostname { len, ok: len == want }
}

/// `ParseCIDRBlockNonStandardURLFormat()`: "<IPv4>/<bits>" or
/// "[<IPv6>]/<bits>". Returns (address length, prefix length) on success.
pub fn parse_cidr_block_url_format(literal: &[u8], out: &mut [u8; 16]) -> Option<(usize, usize)> {
    let (host, bits) = split_cidr(literal)?;
    let h = parse_url_hostname(host, out);
    if !h.ok {
        return None;
    }
    Some((h.len, check_prefix(h.len, bits)?))
}

// ---------------------------------------------------------------------------
// DNS64 (RFC 6052).
// ---------------------------------------------------------------------------

/// Mirrors `net::Dns64PrefixLength`; the discriminants match the C++ enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Dns64 {
    K32 = 0,
    K40 = 1,
    K48 = 2,
    K56 = 3,
    K64 = 4,
    K96 = 5,
    Invalid = 6,
}

/// Where each prefix length puts the 4 IPv4 bytes inside the IPv6 address
/// (bits 64..71, byte 8, are always skipped), in the order C++ checks them.
const DNS64_LAYOUTS: [(Dns64, [usize; 4]); 6] = [
    (Dns64::K96, [12, 13, 14, 15]),
    (Dns64::K64, [9, 10, 11, 12]),
    (Dns64::K56, [7, 9, 10, 11]),
    (Dns64::K48, [6, 7, 9, 10]),
    (Dns64::K40, [5, 6, 7, 9]),
    (Dns64::K32, [4, 5, 6, 7]),
];

fn dns64_positions(p: Dns64) -> Option<[usize; 4]> {
    DNS64_LAYOUTS.iter().find(|(k, _)| *k == p).map(|&(_, pos)| pos)
}

/// `ExtractPref64FromIpv4onlyArpaAAAA()`: finds where ipv4only.arpa's
/// 192.0.0.170 or 192.0.0.171 is embedded in the 16-byte `addr`.
pub fn extract_pref64(addr: &[u8]) -> Dns64 {
    for &(kind, pos) in &DNS64_LAYOUTS {
        let v4 = pos.map(|i| addr[i]);
        if matches!(v4, [192, 0, 0, 170 | 171]) {
            return kind;
        }
    }
    Dns64::Invalid
}

/// `ConvertIPv4ToIPv4EmbeddedIPv6()`: embeds the 4-byte `v4` into the 16-byte
/// `v6` prefix. Returns the output length: 16, or 4 (a copy of `v4`) for
/// `Dns64::Invalid`.
pub fn embed_ipv4_in_ipv6(v4: &[u8], v6: &[u8], prefix: Dns64, out: &mut [u8; 16]) -> usize {
    let Some(pos) = dns64_positions(prefix) else {
        out[..4].copy_from_slice(&v4[..4]);
        return IPV4_SIZE;
    };
    // The prefix comes from `v6`: its first 12 bytes for /96, otherwise the
    // bytes before the IPv4 part, never byte 8 (bits 64..71 must be zero).
    // Everything else that is not an IPv4 byte is zero.
    let prefix_len = if prefix == Dns64::K96 { 12 } else { pos[0].min(8) };
    *out = [0; 16];
    out[..prefix_len].copy_from_slice(&v6[..prefix_len]);
    for (&i, &b) in pos.iter().zip(&v4[..4]) {
        out[i] = b;
    }
    IPV6_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Option<Vec<u8>> {
        let mut out = [0u8; 16];
        parse_ip_literal(s.as_bytes(), &mut out).map(|n| out[..n].to_vec())
    }

    fn fmt(addr: &[u8]) -> String {
        let mut buf = [0u8; 64];
        let n = format_ip(addr, &mut buf);
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    fn v6(s: &str) -> Vec<u8> {
        parse(s).unwrap()
    }

    #[test]
    fn parses_ipv4() {
        assert_eq!(parse("192.168.0.1"), Some(vec![192, 168, 0, 1]));
        assert_eq!(parse("0x7f.1"), Some(vec![127, 0, 0, 1]));
        assert_eq!(parse("010.0.0.1"), Some(vec![8, 0, 0, 1]));
        assert_eq!(parse("4294967295"), Some(vec![255; 4]));
        assert_eq!(parse("1.2.3.4."), Some(vec![1, 2, 3, 4]));
        assert_eq!(parse("0x"), Some(vec![0; 4]));
        assert_eq!(parse("1.2.65535"), Some(vec![1, 2, 255, 255]));
        assert_eq!(parse("4294967296"), None);
        assert_eq!(parse("1.2.3.256"), None);
        assert_eq!(parse("256.1.1.1"), None);
        assert_eq!(parse("1.2.3.4.5"), None);
        assert_eq!(parse("09.1.1.1"), None);
        assert_eq!(parse("1..2"), None);
        assert_eq!(parse(""), None);
        assert_eq!(parse("."), None);
        assert_eq!(parse("example.com"), None);
        assert_eq!(parse("1.2.3.4.."), None);
        assert_eq!(parse("0x100000000"), None);
        assert_eq!(parse("00000000000000000000001.2.3.4"), Some(vec![1, 2, 3, 4]));
    }

    #[test]
    fn parses_ipv6() {
        assert_eq!(parse("::1"), Some([[0u8; 15].as_slice(), &[1]].concat()));
        assert_eq!(parse("::"), Some(vec![0; 16]));
        let mut want = vec![0u8; 16];
        want[10] = 0xff;
        want[11] = 0xff;
        want[12..].copy_from_slice(&[192, 168, 0, 1]);
        assert_eq!(parse("::ffff:192.168.0.1"), Some(want));
        assert_eq!(
            parse("1:2:3:4:5:6:7:8"),
            Some(vec![0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8])
        );
        assert!(parse("1::").is_some());
        assert!(parse("1:2:3:4:5:6:7::").is_some());
        assert!(parse("::2:3:4:5:6:7:8").is_some());
        assert_eq!(parse("1:2:3:4:5:6:7:8:9"), None);
        assert_eq!(parse("1::2::3"), None);
        assert_eq!(parse("12345::"), None);
        assert_eq!(parse(":1"), None);
        assert_eq!(parse("1:"), None);
        assert_eq!(parse("1:::"), None);
        assert_eq!(parse("::1:"), None);
        assert_eq!(parse("::1.2.3"), None);
        assert_eq!(parse("::1.2.3.4."), None);
        assert_eq!(parse("[::1]"), None);
        assert_eq!(parse("::g"), None);
        assert_eq!(parse("1:2:3:4:5:6:1.2.3.4"), parse("1:2:3:4:5:6:102:304"));
        assert_eq!(parse("1:2:3:4:5:6:7:1.2.3.4"), None);
    }

    #[test]
    fn formats() {
        assert_eq!(fmt(&[192, 168, 0, 1]), "192.168.0.1");
        assert_eq!(fmt(&[0, 0, 0, 0]), "0.0.0.0");
        assert_eq!(fmt(&v6("::1")), "::1");
        assert_eq!(fmt(&v6("::")), "::");
        assert_eq!(fmt(&v6("1::")), "1::");
        assert_eq!(fmt(&v6("1:0:0:2:0:0:0:3")), "1:0:0:2::3");
        assert_eq!(fmt(&v6("1:0:2:0:3:0:4:0")), "1:0:2:0:3:0:4:0");
        assert_eq!(fmt(&v6("1:0:0:2:0:0:3:4")), "1::2:0:0:3:4");
        assert_eq!(fmt(&v6("abcd:EF01::ffff")), "abcd:ef01::ffff");
        assert_eq!(fmt(&v6("::ffff:1.2.3.4")), "::ffff:102:304");
        assert_eq!(fmt(&[1, 2, 3]), "");
        assert_eq!(fmt(&[]), "");
        let mut buf = [0u8; MAX_FORMATTED_WITH_PORT_LEN];
        let n = format_ip_with_port(&[255; 16], 65535, &mut buf);
        assert_eq!(&buf[..n], b"[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535");
        let n = format_ip_with_port(&[1, 2, 3, 4], 80, &mut buf);
        assert_eq!(&buf[..n], b"1.2.3.4:80");
        assert_eq!(format_ip_with_port(&[], 80, &mut buf), 0);
    }

    #[test]
    fn classifies() {
        assert!(!is_publicly_routable(&[10, 1, 2, 3]));
        assert!(!is_publicly_routable(&[100, 127, 0, 0]));
        assert!(is_publicly_routable(&[100, 128, 0, 0]));
        assert!(!is_publicly_routable(&[198, 19, 0, 0]));
        assert!(is_publicly_routable(&[198, 20, 0, 0]));
        assert!(is_publicly_routable(&[8, 8, 8, 8]));
        assert!(!is_publicly_routable(&[240, 0, 0, 1]));
        assert!(is_publicly_routable(&v6("2001:db8::1")));
        assert!(is_publicly_routable(&v6("ff02::1")));
        assert!(!is_publicly_routable(&v6("fe80::1")));
        assert!(!is_publicly_routable(&v6("::ffff:10.0.0.1")));
        assert!(is_publicly_routable(&v6("::ffff:8.8.8.8")));
        assert!(is_publicly_routable(&[]));

        assert!(is_multicast(&[224, 0, 0, 1]) && is_multicast(&[239, 0, 0, 1]));
        assert!(!is_multicast(&[240, 0, 0, 1]));
        assert!(is_multicast(&v6("::ffff:224.0.0.1")) && is_multicast(&v6("ff00::")));
        assert!(!is_multicast(&v6("::ffff:1.0.0.1")));

        assert!(is_zero(&[0; 4]) && is_zero(&[0; 6]) && !is_zero(&[]));
        assert!(is_loopback(&[127, 9, 9, 9]) && is_loopback(&v6("::1")));
        assert!(!is_loopback(&v6("::2")));
        assert!(is_link_local(&[169, 254, 1, 1]) && is_link_local(&v6("febf::")));
        assert!(is_link_local(&v6("::ffff:169.254.0.1")) && !is_link_local(&v6("fec0::")));
        assert!(is_unique_local_ipv6(&v6("fd00::")) && !is_unique_local_ipv6(&v6("fe00::")));
        assert!(is_ipv4_mapped_ipv6(&v6("::ffff:0:0")) && !is_ipv4_mapped_ipv6(&[0; 4]));
    }

    #[test]
    fn masks_and_prefixes() {
        let mut m = [7u8; 16];
        assert!(create_mask(20, 4, &mut m));
        assert_eq!(&m[..4], &[255, 255, 240, 0]);
        assert!(create_mask(128, 16, &mut m) && m == [255; 16]);
        assert!(create_mask(0, 16, &mut m) && m == [0; 16]);
        assert!(!create_mask(33, 4, &mut m));
        assert!(!create_mask(8, 5, &mut m));

        assert!(matches_prefix(&[192, 168, 1, 5], &[192, 168, 0, 0], 16));
        assert!(!matches_prefix(&[192, 169, 1, 5], &[192, 168, 0, 0], 16));
        assert!(matches_prefix(&[10, 0, 0, 1], &v6("::ffff:10.0.0.0"), 104));
        assert!(matches_prefix(&v6("::ffff:10.1.2.3"), &[10, 0, 0, 0], 8));
        assert!(!matches_prefix(&v6("::1"), &[0, 0, 0, 0], 0));

        assert_eq!(common_prefix_length(&[0xff, 0x80], &[0xff, 0xc0]), 9);
        assert_eq!(common_prefix_length(&[1, 2], &[1, 2]), 16);
        assert_eq!(mask_prefix_length(&[255, 255, 254, 0]), 23);
        assert_eq!(mask_prefix_length(&[255; 16]), 128);
    }

    #[test]
    fn cidr() {
        let mut out = [0u8; 16];
        assert_eq!(parse_cidr_block(b" 10.0.0.0 / 8 ", &mut out), Cidr::Ok(4, 8));
        assert_eq!(parse_cidr_block(b"::1/128", &mut out), Cidr::Ok(16, 128));
        assert_eq!(parse_cidr_block(b"::1/129", &mut out), Cidr::BadPrefix(16));
        assert_eq!(parse_cidr_block(b"1.2.3.4/+8", &mut out), Cidr::BadPrefix(4));
        assert_eq!(parse_cidr_block(b"1.2.3.4/", &mut out), Cidr::BadPrefix(4));
        assert_eq!(parse_cidr_block(b"1.2.3.4/008", &mut out), Cidr::Ok(4, 8));
        assert_eq!(parse_cidr_block(b"x/8", &mut out), Cidr::BadAddress);
        assert_eq!(parse_cidr_block(b"1.2.3.4", &mut out), Cidr::BadFormat);
        assert_eq!(parse_cidr_block(b"1/2/3", &mut out), Cidr::BadFormat);

        assert_eq!(parse_cidr_block_url_format(b"[::1]/64", &mut out), Some((16, 64)));
        assert_eq!(parse_cidr_block_url_format(b"::1/64", &mut out), None);
        assert_eq!(parse_cidr_block_url_format(b"1.2.3.4/33", &mut out), None);

        assert_eq!(parse_url_hostname(b"[1.2.3.4]", &mut out), Hostname { len: 4, ok: false });
        assert_eq!(parse_url_hostname(b"[::]", &mut out), Hostname { len: 16, ok: true });
        assert_eq!(parse_url_hostname(b"::", &mut out), Hostname { len: 16, ok: false });
        assert_eq!(parse_url_hostname(b"[]", &mut out), Hostname { len: 0, ok: false });
    }

    #[test]
    fn dns64() {
        assert_eq!(extract_pref64(&v6("64:ff9b::192.0.0.170")), Dns64::K96);
        assert_eq!(extract_pref64(&v6("64:ff9b::c0:0:aa00:0")), Dns64::K64);
        assert_eq!(extract_pref64(&v6("64:ff9b:0:c0:0:aa::")), Dns64::K56);
        assert_eq!(extract_pref64(&v6("64:ff9b:0:c000:0:ab00::")), Dns64::K48);
        assert_eq!(extract_pref64(&v6("64:ff9b:c0:0:aa::")), Dns64::K40);
        assert_eq!(extract_pref64(&v6("64:ff9b:c000:ab::")), Dns64::K32);
        assert_eq!(extract_pref64(&v6("64:ff9b::1")), Dns64::Invalid);

        let pref = v6("2001:db8:1:2:3:4:5:6");
        let v4 = [1u8, 2, 3, 4];
        let mut out = [0u8; 16];
        let cases = [
            (Dns64::K96, "2001:db8:1:2:3:4:102:304"),
            (Dns64::K64, "2001:db8:1:2:1:203:400:0"),
            (Dns64::K56, "2001:db8:1:1:2:304::"),
            (Dns64::K48, "2001:db8:1:102:3:400::"),
            (Dns64::K40, "2001:db8:1:203:4::"),
            (Dns64::K32, "2001:db8:102:304::"),
        ];
        for (p, want) in cases {
            assert_eq!(embed_ipv4_in_ipv6(&v4, &pref, p, &mut out), 16);
            assert_eq!(fmt(&out), want, "{p:?}");
        }
        assert_eq!(embed_ipv4_in_ipv6(&v4, &pref, Dns64::Invalid, &mut out), 4);
        assert_eq!(&out[..4], &v4);
    }
}
