// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! The bundled, curated UDP payloads: project-authored requests for a bounded
//! set of ports, built from the same profile blocks an operator document
//! uses. A matched response check is a configured check that matched, not
//! service identification.

use std::collections::{BTreeMap, btree_map::Entry};
use std::sync::{Arc, LazyLock};

use packetcraftr_core::document::udp_profiles;

use super::UdpProfile;
use crate::probe;
use crate::scan::DataSet;

/// Matches `dataset.version` in `data/udp-payloads.provenance.yaml`; any
/// change to the payload document bumps both.
pub const CURATED_UDP_PAYLOADS_VERSION: &str = "1.0.0";

const DATA_SET: DataSet = DataSet {
    name: "udp-payloads",
    version: CURATED_UDP_PAYLOADS_VERSION,
};

pub const DOCUMENT: &[u8] = crate::data::UDP_PAYLOADS;

static BUNDLED: LazyLock<BTreeMap<u16, Arc<UdpProfile>>> = LazyLock::new(|| {
    let assignments =
        udp_profiles::parse(DOCUMENT).expect("bundled UDP payloads are a valid profile document");
    super::compile(assignments).expect("bundled UDP payloads compile")
});

/// The curated profile for each covered UDP port.
pub fn bundled() -> &'static BTreeMap<u16, Arc<UdpProfile>> {
    &BUNDLED
}

pub const fn data_set() -> DataSet {
    DATA_SET
}

/// Operator profiles combined with the curated payloads for the planned UDP
/// endpoints.
#[derive(Clone, Debug, Default)]
pub struct Merged {
    pub profiles: BTreeMap<u16, Arc<UdpProfile>>,
    /// Planned UDP ports that carry a curated payload.
    pub applied: Vec<u16>,
    /// Planned UDP ports where an operator profile replaced the curated one.
    pub overridden: Vec<u16>,
}

/// An operator profile always wins over the curated payload for its port;
/// each such port is reported in `overridden` so the replacement is visible.
pub fn merge(operator: BTreeMap<u16, Arc<UdpProfile>>, endpoints: &[probe::Endpoint]) -> Merged {
    let mut merged = Merged {
        profiles: operator,
        ..Merged::default()
    };
    for endpoint in endpoints {
        let probe::Endpoint::Udp { port } = *endpoint else {
            continue;
        };
        let Some(curated) = BUNDLED.get(&port) else {
            continue;
        };
        match merged.profiles.entry(port) {
            Entry::Occupied(_) => merged.overridden.push(port),
            Entry::Vacant(vacant) => {
                vacant.insert(Arc::clone(curated));
                merged.applied.push(port);
            }
        }
    }
    merged.applied.sort_unstable();
    merged.overridden.sort_unstable();
    merged
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use packetcraftr_core::document::udp_profiles::{Config, Payload, ResponseCheck};

    use super::*;

    fn operator_profile() -> Arc<UdpProfile> {
        Arc::new(
            UdpProfile::new(Config {
                name: "operator".into(),
                request: Payload::Bytes {
                    data: Bytes::from_static(b"x"),
                },
                response: ResponseCheck::Any {},
            })
            .unwrap(),
        )
    }

    #[test]
    fn bundled_payloads_compile_with_published_version() {
        assert!(!bundled().is_empty());
        let provenance = include_str!("../../../data/udp-payloads.provenance.yaml");
        let dataset: Vec<&str> = provenance
            .lines()
            .skip_while(|line| line.trim() != "dataset:")
            .skip(1)
            .take_while(|line| line.starts_with(char::is_whitespace))
            .collect();
        assert!(!dataset.is_empty(), "provenance has no dataset block");
        let field = |name: &str| {
            dataset
                .iter()
                .map(|line| line.trim())
                .find_map(|line| line.strip_prefix(name))
                .map(|value| value.trim().trim_matches('"'))
                .unwrap_or_else(|| panic!("provenance dataset declares no {name}"))
        };
        assert_eq!(data_set().name, field("name:"));
        assert_eq!(data_set().version, field("version:"));
    }

    #[test]
    fn curated_payloads_require_planned_udp_endpoints() {
        let port = *bundled().keys().next().unwrap();
        let applied = merge(BTreeMap::new(), &[probe::Endpoint::Udp { port }]);
        assert_eq!(applied.applied, [port]);
        assert!(applied.overridden.is_empty());
        assert!(Arc::ptr_eq(&applied.profiles[&port], &bundled()[&port]));
        let skipped = merge(BTreeMap::new(), &[probe::Endpoint::Tcp { port }]);
        assert!(skipped.applied.is_empty());
        assert!(skipped.profiles.is_empty());
    }

    #[test]
    fn operator_profile_overrides_curated_port_payload() {
        let port = *bundled().keys().next().unwrap();
        let operator = operator_profile();
        let merged = merge(
            BTreeMap::from([(port, Arc::clone(&operator))]),
            &[probe::Endpoint::Udp { port }],
        );
        assert_eq!(merged.overridden, [port]);
        assert!(merged.applied.is_empty());
        assert!(Arc::ptr_eq(&merged.profiles[&port], &operator));
    }
}
