// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{
    ERROR_ADDRESS_NOT_ASSOCIATED, ERROR_HOST_UNREACHABLE, ERROR_NETWORK_UNREACHABLE, ERROR_NO_DATA,
    ERROR_NOT_FOUND, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKADDR_INET,
};

use crate::platform::interface::iphelper::{
    adapter::{WindowsAdapter, adapter_index_for, find_windows_adapter},
    adapter_snapshots, win32_error,
};
use crate::platform::route::{InterfaceCandidate, constrain_by_preferred_source};
use crate::route::normalize::{NativeRouteSnapshot, finish_route, interface_decision};
use crate::{
    interface::{self, Id as InterfaceId},
    route::{self, Decision, SelectionReason},
};
use packetcraftr_core::budget::Deadline;

pub(in crate::platform) fn route(
    destination: IpAddr,
    interface_hint: Option<&InterfaceId>,
    preferred_source: Option<IpAddr>,
    deadline: &Deadline,
) -> Result<Decision, route::Error> {
    let available = adapter_snapshots()?;
    let constrained_interface = constrain_interface(&available, interface_hint, preferred_source)?;
    deadline.live_remaining().map_err(|interrupted| {
        route::Error::interrupted(interrupted, "selecting the Windows best route")
    })?;
    let best_route = query_best_route(
        destination,
        preferred_source,
        constrained_interface.as_ref(),
    )?;
    let requested = interface_hint.cloned().or_else(|| {
        constrained_interface.as_ref().map(|adapter| InterfaceId {
            name: adapter.interface.id.name.clone(),
            index: adapter_index_for(adapter, destination),
        })
    });
    finish_best_route(
        &available,
        destination,
        requested.as_ref(),
        preferred_source,
        best_route,
    )
}

fn finish_best_route(
    available: &[WindowsAdapter],
    destination: IpAddr,
    requested: Option<&InterfaceId>,
    preferred_source: Option<IpAddr>,
    best: BestRoute,
) -> Result<Decision, route::Error> {
    let selected_source =
        sockaddr_inet_ip(&best.source).filter(|address| !address.is_unspecified());
    let local_addresses = available
        .iter()
        .flat_map(|adapter| {
            adapter
                .interface
                .addresses
                .iter()
                .map(|assigned| assigned.address)
        })
        .collect();
    let interface = best_route_interface(available, &best.row, requested)?;
    let next_hop = sockaddr_inet_ip(&best.row.NextHop).filter(|address| !address.is_unspecified());
    finish_route(
        destination,
        requested,
        preferred_source,
        NativeRouteSnapshot {
            interface,
            local_addresses,
            selected_source,
            next_hop,
            route_mtu: None,
            selection_reason: if best.row.Loopback {
                SelectionReason::Local
            } else if next_hop.is_some() {
                SelectionReason::Gateway
            } else {
                SelectionReason::OnLink
            },
        },
    )
}

#[expect(
    unsafe_code,
    reason = "reads the integer value of initialized adapter LUIDs"
)]
fn best_route_interface(
    adapters: &[WindowsAdapter],
    row: &MIB_IPFORWARD_ROW2,
    requested: Option<&InterfaceId>,
) -> Result<interface::Info, route::Error> {
    let output_index = row.InterfaceIndex;
    let adapter = adapters
        .iter()
        // SAFETY: every initialized byte of a NET_LUID_LH is valid as a u64.
        .find(|adapter| unsafe { adapter.luid.Value == row.InterfaceLuid.Value })
        .ok_or_else(|| route::Error::InterfaceNotFound {
            name: requested.map_or_else(|| format!("index-{output_index}"), |id| id.name.clone()),
            index: output_index,
        })?;
    let mut interface = adapter.interface.clone();
    interface.id.index = requested
        .filter(|requested| adapter.has_identity(requested))
        .map_or(output_index, |requested| requested.index);
    Ok(interface)
}

fn constrain_interface(
    available: &[WindowsAdapter],
    interface_hint: Option<&InterfaceId>,
    preferred_source: Option<IpAddr>,
) -> Result<Option<WindowsAdapter>, route::Error> {
    let requested = interface_hint
        .map(|requested| find_windows_adapter(available, requested))
        .transpose()?;
    constrain_by_preferred_source(available, interface_hint, requested, preferred_source)
}

impl InterfaceCandidate for WindowsAdapter {
    fn interface(&self) -> &crate::interface::Info {
        &self.interface
    }
}

struct BestRoute {
    row: MIB_IPFORWARD_ROW2,
    source: SOCKADDR_INET,
}

#[expect(
    unsafe_code,
    reason = "queries the Windows route table via GetBestRoute2 FFI"
)]
fn query_best_route(
    destination: IpAddr,
    preferred_source: Option<IpAddr>,
    constrained_interface: Option<&WindowsAdapter>,
) -> Result<BestRoute, route::Error> {
    let interface_index =
        constrained_interface.map_or(0, |adapter| adapter_index_for(adapter, destination));
    let destination_address = encode_address(destination, interface_index);
    let source_address = preferred_source.map(|source| encode_address(source, interface_index));
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: all pointers refer to initialized structures for this synchronous IP Helper call.
    let result = unsafe {
        GetBestRoute2(
            constrained_interface.map(|adapter| &adapter.luid as *const NET_LUID_LH),
            interface_index,
            source_address.as_ref().map(|source| source as *const _),
            &destination_address,
            0,
            &mut row,
            &mut source,
        )
    };
    if result != NO_ERROR {
        if matches!(
            result,
            ERROR_NOT_FOUND
                | ERROR_NO_DATA
                | ERROR_NETWORK_UNREACHABLE
                | ERROR_HOST_UNREACHABLE
                | ERROR_ADDRESS_NOT_ASSOCIATED
        ) {
            return Err(route::Error::RouteNotFound { destination });
        }
        return Err(win32_error("GetBestRoute2", result));
    }
    Ok(BestRoute { row, source })
}

pub(in crate::platform) fn interface_route(
    adapters: &[WindowsAdapter],
    requested: &InterfaceId,
) -> Result<Decision, route::Error> {
    let mut interface = find_windows_adapter(adapters, requested)?.interface;
    interface.id.index = requested.index;
    interface_decision(interface)
}

fn encode_address(address: IpAddr, scope_id: u32) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(address) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(address.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        },
        IpAddr::V6(address) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: address.octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    // GetBestRoute2 accepts a scope ID only for link-local or multicast IPv6.
                    sin6_scope_id: if address.is_unicast_link_local() || address.is_multicast() {
                        scope_id
                    } else {
                        0
                    },
                },
            },
        },
    }
}

#[expect(
    unsafe_code,
    reason = "reads active WinSock SOCKADDR_INET union fields"
)]
fn sockaddr_inet_ip(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family field is common to every SOCKADDR_INET union member.
    let family = unsafe { address.si_family };
    match family {
        AF_INET => {
            // SAFETY: AF_INET identifies the active IPv4 union member.
            let bytes = unsafe { address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() };
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
        AF_INET6 => {
            // SAFETY: AF_INET6 identifies the active IPv6 union member.
            let bytes = unsafe { address.Ipv6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::Capability;
    use packetcraftr_core::frame::LinkType;

    #[test]
    fn windows_route_preserves_the_requested_dual_stack_identity() {
        let source = "2001:db8::1".parse().unwrap();
        let destination = "2001:db8::2".parse().unwrap();
        let adapter = WindowsAdapter {
            interface: interface::Info {
                id: InterfaceId {
                    name: "dual stack".to_owned(),
                    index: 8,
                },
                description: None,
                mac_address: None,
                addresses: vec![interface::Address {
                    address: source,
                    prefix_length: 64,
                }],
                flags: interface::Flags::default(),
                mtu: Some(1500),
                capability: Capability::Layer3,
                link_type: LinkType::RAW,
            },
            ipv4_index: 8,
            ipv6_index: 23,
            luid: NET_LUID_LH { Value: 1 },
        };
        let ipv4_identity = adapter.interface.id.clone();
        let ipv6_identity = adapter.clone().ipv6_interface().unwrap().id;
        let best = BestRoute {
            row: MIB_IPFORWARD_ROW2 {
                InterfaceIndex: adapter.ipv6_index,
                InterfaceLuid: adapter.luid,
                ..Default::default()
            },
            source: encode_address(source, adapter.ipv6_index),
        };
        let adapters = [adapter];

        let decision =
            finish_best_route(&adapters, destination, Some(&ipv4_identity), None, best).unwrap();
        assert_eq!(decision.interface, ipv4_identity);
        assert_eq!(decision.selected_source, Some(source));
        assert_eq!(
            interface_route(&adapters, &ipv6_identity)
                .unwrap()
                .interface,
            ipv6_identity
        );
    }
}
