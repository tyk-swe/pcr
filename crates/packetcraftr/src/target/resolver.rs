// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Policy-authorized targets and the resolvers that turn hostnames and
//! zones into them.

use std::net::IpAddr;

use serde::Serialize;

use super::{Error, Family, Hostname, SelectedAddress, Target, Zone};

/// Policy-authorized target with private fields that prevent forgery.
#[derive(Clone, Debug, Serialize)]
pub struct Authorized {
    pub(crate) declared: Target,
    pub(crate) selected: Vec<SelectedAddress>,
}

impl Authorized {
    pub fn declared(&self) -> &Target {
        &self.declared
    }

    pub fn addresses(&self) -> Vec<IpAddr> {
        self.selected
            .iter()
            .map(|selected| selected.address)
            .collect()
    }

    pub fn selected(&self) -> &[SelectedAddress] {
        &self.selected
    }

    // authorization only constructs `Authorized` with a non-empty address list
    pub fn selected_address(&self) -> IpAddr {
        self.selected[0].address
    }

    pub fn address_for_family(&self, family: Family) -> Option<IpAddr> {
        self.selected
            .iter()
            .map(|selected| selected.address)
            .find(|address| family.accepts(*address))
    }
}

/// Injectable hostname resolver. Implementations must honor `deadline`, stop
/// once `limit` distinct addresses have been selected, and report a typed
/// overflow.
pub trait Resolver: Send + Sync {
    fn resolve(
        &self,
        hostname: &Hostname,
        limit: usize,
        deadline: &packetcraftr_core::budget::Deadline,
    ) -> Result<Vec<IpAddr>, Error>;

    fn resolve_zone(
        &self,
        zone: &Zone,
        _deadline: &packetcraftr_core::budget::Deadline,
    ) -> Result<packetcraftr_netio::interface::Id, Error> {
        Err(Error::ZoneCapability { zone: zone.clone() })
    }
}

pub(crate) trait ResolveTarget {
    fn resolve_and_authorize(
        &mut self,
        target: &Target,
        deadline: &packetcraftr_core::budget::Deadline,
    ) -> Result<Authorized, packetcraftr_core::error::BoundaryError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(
        &self,
        hostname: &Hostname,
        limit: usize,
        deadline: &packetcraftr_core::budget::Deadline,
    ) -> Result<Vec<IpAddr>, Error> {
        let addresses = packetcraftr_netio::resolution::system(hostname.as_str(), limit, deadline)?;
        distinct_addresses(hostname, addresses, limit)
    }

    fn resolve_zone(
        &self,
        zone: &Zone,
        deadline: &packetcraftr_core::budget::Deadline,
    ) -> Result<packetcraftr_netio::interface::Id, Error> {
        let interfaces = packetcraftr_netio::interface::SystemProvider
            .ipv6_interfaces(deadline)
            .map_err(|source| Error::ZoneResolution {
                zone: zone.clone(),
                source,
            })?;
        resolve_zone_from(zone, interfaces.into_iter().map(|info| info.id))
    }
}

fn resolve_zone_from(
    zone: &Zone,
    interfaces: impl IntoIterator<Item = packetcraftr_netio::interface::Id>,
) -> Result<packetcraftr_netio::interface::Id, Error> {
    let mut matches = interfaces.into_iter().filter(|id| match zone.index() {
        Some(index) => id.index == index,
        None => id.name == zone.as_str(),
    });
    let resolved = matches
        .next()
        .ok_or_else(|| Error::UnknownZone { zone: zone.clone() })?;
    if matches.next().is_some() {
        return Err(Error::AmbiguousZone { zone: zone.clone() });
    }
    valid_zone_interface(zone, resolved)
}

pub(crate) fn valid_zone_interface(
    zone: &Zone,
    interface: packetcraftr_netio::interface::Id,
) -> Result<packetcraftr_netio::interface::Id, Error> {
    if !interface.is_complete() {
        return Err(Error::InvalidZoneInterface {
            zone: zone.clone(),
            interface,
        });
    }
    Ok(interface)
}

/// Keeps each address in first-seen order. Only distinct addresses count
/// toward `limit`.
pub(crate) fn distinct_addresses(
    hostname: &Hostname,
    resolved: impl IntoIterator<Item = IpAddr>,
    limit: usize,
) -> Result<Vec<IpAddr>, Error> {
    let mut addresses = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for address in resolved {
        if !seen.insert(address) {
            continue;
        }
        if addresses.len() >= limit {
            return Err(Error::AddressLimit {
                hostname: hostname.to_string(),
                limit,
            });
        }
        addresses.push(address);
    }
    if addresses.is_empty() {
        return Err(Error::NoAddresses {
            hostname: hostname.to_string(),
        });
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::distinct_addresses;
    use crate::target::Error as TargetError;

    #[test]
    fn zone_resolution_requires_a_complete_identity() {
        use packetcraftr_netio::interface::Id;

        for (zone, interface) in [
            (
                "1",
                Id {
                    name: String::new(),
                    index: 1,
                },
            ),
            (
                "test0",
                Id {
                    name: "test0".into(),
                    index: 0,
                },
            ),
        ] {
            let zone = zone.parse().unwrap();
            assert!(
                matches!(super::resolve_zone_from(&zone, [interface.clone()]),
                Err(TargetError::InvalidZoneInterface { zone: actual_zone, interface: actual_interface })
                    if actual_zone == zone && actual_interface == interface)
            );
        }
        let interface = Id {
            name: "test0".into(),
            index: 1,
        };
        for zone in ["1", "test0"] {
            assert_eq!(
                super::resolve_zone_from(&zone.parse().unwrap(), [interface.clone()]).unwrap(),
                interface
            );
        }
    }

    #[test]
    fn distinct_resolver_order_and_limit() {
        let hostname = "test.local".parse().unwrap();
        let a = "127.0.0.1".parse().unwrap();
        let b = "127.0.0.2".parse().unwrap();
        assert_eq!(
            distinct_addresses(&hostname, [b, a, b, a], 2).unwrap(),
            [b, a]
        );
        assert!(matches!(
            distinct_addresses(&hostname, [b, a, b], 1),
            Err(TargetError::AddressLimit { .. })
        ));
    }
}
