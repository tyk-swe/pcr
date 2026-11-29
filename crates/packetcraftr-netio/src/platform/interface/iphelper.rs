// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::platform) mod adapter;

use std::mem::{align_of, size_of};
#[cfg(native_layer3)]
use std::net::IpAddr;

use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, GET_ADAPTERS_ADDRESSES_FLAGS, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;

use self::adapter::{BufferBounds, WindowsAdapter, parse_adapters};
use crate::{interface, native, platform::common::on_worker};
use packetcraftr_core::budget::Deadline;
use packetcraftr_core::error::Source;

pub(crate) fn interfaces(deadline: &Deadline) -> Result<Vec<interface::Info>, interface::Error> {
    on_worker(deadline, "enumerating Windows interfaces", |_| {
        Ok(adapter_snapshots()?
            .into_iter()
            .map(|adapter| adapter.interface)
            .collect())
    })
    .map_err(interface::Error::native)
}

pub(crate) fn ipv6_interfaces(
    deadline: &Deadline,
) -> Result<Vec<interface::Info>, interface::Error> {
    on_worker(deadline, "enumerating Windows IPv6 interfaces", |_| {
        Ok(adapter_snapshots()?
            .into_iter()
            .filter_map(WindowsAdapter::ipv6_interface)
            .collect())
    })
    .map_err(interface::Error::native)
}

#[cfg(native_layer2)]
pub(in crate::platform) fn interfaces_for_identity(
    expected: &interface::Id,
    deadline: &Deadline,
) -> Result<Vec<interface::Info>, interface::Error> {
    let index = expected.index;
    on_worker(deadline, "checking Windows interface identity", move |_| {
        Ok(snapshots_for_index(adapter_snapshots()?, index))
    })
    .map_err(interface::Error::native)
}

#[cfg(native_layer2)]
pub(super) fn verify_identity(expected: &interface::Id) -> Result<(), crate::Error> {
    let adapters = adapter_snapshots().map_err(interface::Error::native)?;
    let interfaces = snapshots_for_index(adapters, expected.index);
    interface::verify_snapshot_identity(interfaces, expected).map(|_| ())
}

#[cfg(native_layer3)]
pub(in crate::platform) fn socket_interface_index(
    expected: &interface::Id,
    destination: IpAddr,
) -> Result<u32, crate::Error> {
    let adapters = adapter_snapshots().map_err(interface::Error::native)?;
    let index = adapters
        .iter()
        .find(|adapter| adapter.has_identity(expected))
        .map(|adapter| adapter::adapter_index_for(adapter, destination));
    interface::verify_snapshot_identity(snapshots_for_index(adapters, expected.index), expected)?;
    index
        .filter(|index| *index != 0)
        .ok_or_else(|| crate::Error::Device {
            interface: expected.name.clone(),
            message: format!(
                "interface has no Windows index for the address family of {destination}"
            ),
            source: None,
        })
}

#[cfg(native_send)]
fn snapshots_for_index(adapters: Vec<WindowsAdapter>, index: u32) -> Vec<interface::Info> {
    adapters
        .into_iter()
        .filter_map(|adapter| {
            if adapter.ipv6_index == index {
                adapter.ipv6_interface()
            } else {
                Some(adapter.interface)
            }
        })
        .collect()
}

#[expect(
    unsafe_code,
    reason = "GetAdaptersAddresses fills a caller-sized buffer through unsafe FFI"
)]
pub(in crate::platform) fn adapter_snapshots() -> Result<Vec<WindowsAdapter>, native::Error> {
    const FLAGS: GET_ADAPTERS_ADDRESSES_FLAGS = GET_ADAPTERS_ADDRESSES_FLAGS(
        GAA_FLAG_INCLUDE_PREFIX.0
            | GAA_FLAG_SKIP_ANYCAST.0
            | GAA_FLAG_SKIP_MULTICAST.0
            | GAA_FLAG_SKIP_DNS_SERVER.0,
    );
    let mut required = 0_u32;
    // SAFETY: this documented sizing call has null output storage and a valid size pointer.
    let sizing =
        unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC.0), FLAGS, None, None, &mut required) };
    if sizing != ERROR_BUFFER_OVERFLOW.0 && sizing != NO_ERROR.0 {
        return Err(win32_error(
            "GetAdaptersAddresses(size)",
            WIN32_ERROR(sizing),
        ));
    }

    for _ in 0..4 {
        let word_count = usize::try_from(required)
            .ok()
            .map(|bytes| bytes.div_ceil(align_of::<usize>()))
            .filter(|words| *words != 0)
            .ok_or_else(|| native::Error::InvalidResponse {
                message: "Windows reported an invalid adapter buffer size".to_owned(),
            })?;
        // A usize vector supplies alignment at least as strict as every IP Helper structure.
        let mut storage = vec![0_usize; word_count];
        let head = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut supplied = required;
        // SAFETY: `storage` is writable for at least `supplied` bytes and is
        // suitably aligned for IP_ADAPTER_ADDRESSES_LH.
        let result = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                FLAGS,
                None,
                Some(head),
                &mut supplied,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW.0 {
            required = supplied;
            continue;
        }
        if result != NO_ERROR.0 {
            return Err(win32_error("GetAdaptersAddresses", WIN32_ERROR(result)));
        }
        let initialized =
            usize::try_from(supplied).map_err(|_| native::Error::InvalidResponse {
                message: "Windows returned an unrepresentable adapter buffer length".to_owned(),
            })?;
        let allocated = storage
            .len()
            .checked_mul(size_of::<usize>())
            .ok_or_else(|| native::Error::InvalidResponse {
                message: "Windows adapter buffer size overflowed".to_owned(),
            })?;
        if initialized == 0 || initialized > allocated {
            return Err(native::Error::InvalidResponse {
                message: format!(
                    "Windows initialized {initialized} bytes of a {allocated}-byte adapter buffer"
                ),
            });
        }
        let bounds = BufferBounds::new(storage.as_ptr().cast(), initialized)?;
        return parse_adapters(head, bounds);
    }
    Err(native::Error::OperatingSystem {
        operation: "GetAdaptersAddresses",
        message: "adapter list changed during four consecutive reads".to_owned(),
        source: Some(Source::new(std::io::Error::from_raw_os_error(
            ERROR_BUFFER_OVERFLOW.0.cast_signed(),
        ))),
    })
}

pub(in crate::platform) fn win32_error(
    operation: &'static str,
    error: WIN32_ERROR,
) -> native::Error {
    native::Error::OperatingSystem {
        operation,
        message: format!("Win32 error {}", error.0),
        source: Some(Source::new(std::io::Error::from_raw_os_error(
            error.0.cast_signed(),
        ))),
    }
}
