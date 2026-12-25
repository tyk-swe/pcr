// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use packetcraftr_core::error::Kind;
use packetcraftr_core::frame::LinkType;
use packetcraftr_netio::link::Capability;
use packetcraftr_netio::route::{Scope, SelectionReason};

fn test_decision(capability: Capability) -> Decision {
    Decision {
        interface: InterfaceId {
            index: 1,
            name: "test0".into(),
        },
        source_mac: None,
        selected_source: Some("192.0.2.1".parse().unwrap()),
        preferred_source: None,
        next_hop: None,
        selection_reason: SelectionReason::OnLink,
        destination_scope: Scope::Private,
        mtu: 1500,
        capability,
        link_type: LinkType::ETHERNET,
    }
}

fn test_intent(has_link_layer: bool, ip_root: bool) -> PacketIntent {
    PacketIntent {
        has_link_layer,
        has_ip: ip_root,
        ip_root,
        explicit_source: None,
        lookup_destination: Some("192.0.2.2".parse().unwrap()),
        final_destination: Some("192.0.2.2".parse().unwrap()),
        visited_destinations: Vec::new(),
        neighbor_vlan_tags: Vec::new(),
    }
}

#[test]
fn select_link_mode_checks_native_layer2_capability_before_interface_error() {
    let route = test_decision(Capability::Layer3);
    let cases = [
        (test_intent(false, true), Mode::Layer2),
        (test_intent(true, false), Mode::Auto),
    ];

    for (intent, requested) in cases {
        let error = select_link_mode(&intent, &route, requested).unwrap_err();
        if NativeCapability::Transmission(Mode::Layer2).check().is_ok() {
            assert!(matches!(error, Error::Layer2Unsupported));
            assert_eq!(error.classification().code, crate::code::CapabilityLinkMode);
        } else {
            assert!(matches!(
                error,
                Error::Unsupported(ref unsupported)
                    if unsupported.capability == NativeCapability::Transmission(Mode::Layer2)
            ));
            let classification = error.classification();
            assert_eq!(classification.code.as_str(), "capability.unsupported");
            assert_eq!(classification.kind, Kind::Capability);
            assert!(error.to_string().contains("native-layer2"));
        }
    }
}

#[test]
fn select_link_mode_checks_native_layer3_capability_before_interface_error() {
    let route = test_decision(Capability::Layer2);
    let intent = test_intent(false, true);

    let error = select_link_mode(&intent, &route, Mode::Layer3).unwrap_err();
    if NativeCapability::Transmission(Mode::Layer3).check().is_ok() {
        assert!(matches!(error, Error::Layer3Unsupported));
        assert_eq!(error.classification().code, crate::code::CapabilityLinkMode);
    } else {
        assert!(matches!(
            error,
            Error::Unsupported(ref unsupported)
                if unsupported.capability == NativeCapability::Transmission(Mode::Layer3)
        ));
        let classification = error.classification();
        assert_eq!(classification.code.as_str(), "capability.unsupported");
        assert_eq!(classification.kind, Kind::Capability);
        assert!(error.to_string().contains("native-layer3"));
    }
}

#[test]
fn select_link_mode_accepts_supported_interface_capabilities_without_native_features() {
    let l2_route = test_decision(Capability::Layer2);
    let l3_route = test_decision(Capability::Layer3);

    assert_eq!(
        select_link_mode(&test_intent(true, false), &l2_route, Mode::Layer2).unwrap(),
        Mode::Layer2
    );
    assert_eq!(
        select_link_mode(&test_intent(false, true), &l3_route, Mode::Layer3).unwrap(),
        Mode::Layer3
    );
}
