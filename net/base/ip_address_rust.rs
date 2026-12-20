// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `cxx` bridge exposing the Rust implementation of `net/base/ip_address.h`.
//!
//! The logic lives in `ip_address_core.rs`. This file only maps C++-friendly
//! types onto it. Addresses cross the boundary as byte slices; outputs go into
//! fixed-size buffers owned by C++ (an `IPAddressBytes` or a stack array), so
//! nothing is allocated on either side.

mod ip_address_core;

use ip_address_core::{Cidr, Dns64};

#[cxx::bridge(namespace = "net::ip_address_ffi")]
mod ffi {
    /// Outcome of `parse_cidr_block`. See `Cidr` in ip_address_core.rs.
    #[repr(u8)]
    enum CidrStatus {
        BadFormat,
        BadAddress,
        BadPrefix,
        Ok,
    }

    struct CidrResult {
        status: CidrStatus,
        /// Address length written to `out` (BadPrefix and Ok only).
        address_len: u8,
        /// Prefix length (Ok only).
        prefix_len: usize,
    }

    struct HostnameResult {
        /// Address length written to `out`, 0 if nothing parsed.
        address_len: u8,
        ok: bool,
    }

    extern "Rust" {
        /// `out` must be 16 bytes. Returns 4, 16, or 0 on failure.
        fn parse_ip_literal(literal: &[u8], out: &mut [u8]) -> u8;

        /// `out` must be at least 39 bytes. Returns the length written.
        fn format_ip(address: &[u8], out: &mut [u8]) -> usize;
        /// `out` must be at least 47 bytes. Returns the length written.
        fn format_ip_with_port(address: &[u8], port: u16, out: &mut [u8]) -> usize;

        fn is_publicly_routable(address: &[u8]) -> bool;
        fn is_multicast(address: &[u8]) -> bool;
        fn is_zero(address: &[u8]) -> bool;
        fn is_ipv4_mapped_ipv6(address: &[u8]) -> bool;
        fn is_loopback(address: &[u8]) -> bool;
        fn is_link_local(address: &[u8]) -> bool;
        fn is_unique_local_ipv6(address: &[u8]) -> bool;

        /// `out` must be 16 bytes. Writes `address_len` bytes on success.
        fn create_mask(prefix_bits: usize, address_len: usize, out: &mut [u8]) -> bool;
        fn matches_prefix(address: &[u8], prefix: &[u8], prefix_bits: usize) -> bool;
        fn common_prefix_length(a: &[u8], b: &[u8]) -> usize;
        fn mask_prefix_length(mask: &[u8]) -> usize;

        /// `out` must be 16 bytes.
        fn parse_cidr_block(literal: &[u8], out: &mut [u8]) -> CidrResult;
        /// `out` must be 16 bytes. Returns the address length, 0 on failure.
        fn parse_cidr_block_url_format(
            literal: &[u8],
            out: &mut [u8],
            prefix_len: &mut usize,
        ) -> u8;
        /// `out` must be 16 bytes.
        fn parse_url_hostname(hostname: &[u8], out: &mut [u8]) -> HostnameResult;

        /// Returns a `net::Dns64PrefixLength` value.
        fn extract_pref64(address: &[u8]) -> u8;
        /// `prefix` is a `net::Dns64PrefixLength` value. `out` must be 16
        /// bytes. Returns the length written (16, or 4 for kInvalid).
        fn embed_ipv4_in_ipv6(ipv4: &[u8], ipv6: &[u8], prefix: u8, out: &mut [u8]) -> u8;
    }
}

use ffi::{CidrResult, CidrStatus, HostnameResult};

fn out16(out: &mut [u8]) -> &mut [u8; 16] {
    (&mut out[..16]).try_into().unwrap()
}

fn parse_ip_literal(literal: &[u8], out: &mut [u8]) -> u8 {
    ip_address_core::parse_ip_literal(literal, out16(out)).unwrap_or(0) as u8
}

fn format_ip(address: &[u8], out: &mut [u8]) -> usize {
    ip_address_core::format_ip(address, out)
}

fn format_ip_with_port(address: &[u8], port: u16, out: &mut [u8]) -> usize {
    assert!(out.len() >= ip_address_core::MAX_FORMATTED_WITH_PORT_LEN);
    ip_address_core::format_ip_with_port(address, port, out)
}

use ip_address_core::{
    common_prefix_length, create_mask, is_ipv4_mapped_ipv6, is_link_local, is_loopback,
    is_multicast, is_publicly_routable, is_unique_local_ipv6, is_zero, mask_prefix_length,
    matches_prefix,
};

fn parse_cidr_block(literal: &[u8], out: &mut [u8]) -> CidrResult {
    let (status, address_len, prefix_len) =
        match ip_address_core::parse_cidr_block(literal, out16(out)) {
            Cidr::BadFormat => (CidrStatus::BadFormat, 0, 0),
            Cidr::BadAddress => (CidrStatus::BadAddress, 0, 0),
            Cidr::BadPrefix(len) => (CidrStatus::BadPrefix, len as u8, 0),
            Cidr::Ok(len, bits) => (CidrStatus::Ok, len as u8, bits),
        };
    CidrResult { status, address_len, prefix_len }
}

fn parse_cidr_block_url_format(literal: &[u8], out: &mut [u8], prefix_len: &mut usize) -> u8 {
    match ip_address_core::parse_cidr_block_url_format(literal, out16(out)) {
        Some((len, bits)) => {
            *prefix_len = bits;
            len as u8
        }
        None => 0,
    }
}

fn parse_url_hostname(hostname: &[u8], out: &mut [u8]) -> HostnameResult {
    let h = ip_address_core::parse_url_hostname(hostname, out16(out));
    HostnameResult { address_len: h.len as u8, ok: h.ok }
}

fn extract_pref64(address: &[u8]) -> u8 {
    ip_address_core::extract_pref64(address) as u8
}

fn embed_ipv4_in_ipv6(ipv4: &[u8], ipv6: &[u8], prefix: u8, out: &mut [u8]) -> u8 {
    let prefix = match prefix {
        0 => Dns64::K32,
        1 => Dns64::K40,
        2 => Dns64::K48,
        3 => Dns64::K56,
        4 => Dns64::K64,
        5 => Dns64::K96,
        _ => Dns64::Invalid,
    };
    ip_address_core::embed_ipv4_in_ipv6(ipv4, ipv6, prefix, out16(out)) as u8
}
