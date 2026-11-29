// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    mem::{offset_of, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::native;

pub(in crate::platform) fn sockaddr_ip(bytes: &[u8]) -> Option<IpAddr> {
    // Darwin sockaddr stores `sa_family` after its leading length byte.
    let family = *bytes.get(1)? as libc::sa_family_t;
    match i32::from(family) {
        libc::AF_INET if bytes.len() >= size_of::<libc::sockaddr_in>() => {
            let offset = offset_of!(libc::sockaddr_in, sin_addr);
            let octets: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        libc::AF_INET6 if bytes.len() >= size_of::<libc::sockaddr_in6>() => {
            let offset = offset_of!(libc::sockaddr_in6, sin6_addr);
            let mut octets: [u8; 16] = bytes
                .get(offset..offset.checked_add(16)?)?
                .try_into()
                .ok()?;
            let link_local = octets[0] == 0xfe && octets[1] & 0xc0 == 0x80;
            let scoped_multicast = octets[0] == 0xff && matches!(octets[1] & 0x0f, 1 | 2);
            if link_local || scoped_multicast {
                // XNU stores the interface index in the second word of scoped addresses.
                octets[2..4].fill(0);
            }
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// XNU trims trailing zero bytes from netmask sockaddrs and records
/// the shortened length (255.255.255.0 arrives with length 7).
pub(in crate::platform) fn netmask_prefix(bytes: &[u8], interface_address: IpAddr) -> Option<u8> {
    let (offset, width) = match interface_address {
        IpAddr::V4(_) => (offset_of!(libc::sockaddr_in, sin_addr), 4),
        IpAddr::V6(_) => (offset_of!(libc::sockaddr_in6, sin6_addr), 16),
    };
    let present = bytes.get(offset..).unwrap_or_default();
    let copied = present.len().min(width);
    let mut mask = [0_u8; 16];
    mask[..copied].copy_from_slice(&present[..copied]);
    contiguous_prefix(&mask[..width])
}

fn contiguous_prefix(bytes: &[u8]) -> Option<u8> {
    let mut prefix = 0_u32;
    let mut reached_suffix = false;
    for &byte in bytes {
        let leading = byte.leading_ones();
        if (reached_suffix && byte != 0) || byte.count_ones() != leading {
            return None;
        }
        prefix = prefix.checked_add(leading)?;
        reached_suffix |= leading != u8::BITS;
    }
    u8::try_from(prefix).ok()
}

pub(in crate::platform) fn parse_route_addresses(
    bytes: &[u8],
    mask: libc::c_int,
) -> Result<[Option<IpAddr>; libc::RTAX_MAX as usize], native::Error> {
    let mut output = [None; libc::RTAX_MAX as usize];
    let address_slots = output.len();
    let mut offset = 0;
    for (index, slot) in output.iter_mut().enumerate() {
        if mask & (1 << index) == 0 {
            continue;
        }
        let Some(&length_byte) = bytes.get(offset) else {
            return Err(native::Error::InvalidResponse {
                message: "macOS route response truncated its sockaddr list".to_owned(),
            });
        };
        let length = usize::from(length_byte);
        let empty_netmask = index == libc::RTAX_NETMASK as usize && length == 0;
        if length < 2 && !empty_netmask {
            return Err(native::Error::InvalidResponse {
                message: format!(
                    "macOS route response sockaddr index {index} is too short for sa_family: length={length}"
                ),
            });
        }
        let stride = roundup(length);
        let Some(address_end) = offset.checked_add(length) else {
            return Err(native::Error::InvalidResponse {
                message: "macOS route response sockaddr length overflowed".to_owned(),
            });
        };
        if address_end > bytes.len() {
            return Err(native::Error::InvalidResponse {
                message: format!(
                    "macOS route response truncated sockaddr index {index}: offset={offset} length={length} bytes={}",
                    bytes.len()
                ),
            });
        }
        let padded_end = offset.checked_add(stride);
        // index comes from enumerate over output, whose length is RTAX_MAX
        let has_later_address = ((index + 1)..address_slots).any(|later| mask & (1 << later) != 0);
        let next_offset = match padded_end {
            Some(end) if end <= bytes.len() => end,
            // Darwin may omit the unused alignment trailer after the final sockaddr.
            _ if !empty_netmask && !has_later_address && address_end == bytes.len() => address_end,
            _ => {
                return Err(native::Error::InvalidResponse {
                    message: format!(
                        "macOS route response contained an invalid sockaddr at index {index}: offset={offset} length={length} stride={stride} bytes={}",
                        bytes.len()
                    ),
                });
            }
        };
        if empty_netmask {
            if bytes[offset..next_offset].iter().any(|byte| *byte != 0) {
                return Err(native::Error::InvalidResponse {
                    message: "macOS route response zero-length netmask slot contains nonzero bytes"
                        .to_owned(),
                });
            }
        } else {
            *slot = bytes.get(offset..address_end).and_then(sockaddr_ip);
        }
        offset = next_offset;
    }
    Ok(output)
}

pub(in crate::platform) fn roundup(length: usize) -> usize {
    // Darwin routing sockets use 32-bit sockaddr alignment, not pointer-width alignment.
    let alignment = size_of::<u32>();
    if length == 0 {
        alignment
    } else {
        length.next_multiple_of(alignment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_gateway_uses_canonical_ipv6_address() {
        for (on_wire, canonical) in [("fe80:7::1", "fe80::1"), ("2001:db8::1", "2001:db8::1")] {
            let mut bytes = [0; size_of::<libc::sockaddr_in6>()];
            bytes[0] = u8::try_from(bytes.len()).unwrap();
            bytes[1] = u8::try_from(libc::AF_INET6).unwrap();
            let offset = offset_of!(libc::sockaddr_in6, sin6_addr);
            bytes[offset..offset + 16]
                .copy_from_slice(&on_wire.parse::<Ipv6Addr>().unwrap().octets());

            let addresses = parse_route_addresses(&bytes, libc::RTA_GATEWAY).unwrap();
            assert_eq!(
                addresses[libc::RTAX_GATEWAY as usize],
                Some(canonical.parse().unwrap())
            );
        }
    }
}
