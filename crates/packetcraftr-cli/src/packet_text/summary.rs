// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod application;
mod link;
mod network;
mod transport;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use packetcraftr_core::document::{Layer, Packet};
use packetcraftr_core::field::Value;
use packetcraftr_core::protocol::BuiltinProtocol;

use crate::terminal::terminal_safe;

type Fields = BTreeMap<String, Value>;

pub(crate) fn summarize_layer(layer: &Layer) -> Option<String> {
    let protocol = BuiltinProtocol::from_name(&layer.protocol)?;
    let fields = &layer.fields;
    match protocol {
        BuiltinProtocol::Ethernet => link::ethernet(fields),
        BuiltinProtocol::Arp => link::arp(fields),
        BuiltinProtocol::Ipv4 => network::ipv4(fields),
        BuiltinProtocol::Ipv6 => network::ipv6(fields),
        BuiltinProtocol::Icmpv4 => network::icmpv4(fields),
        BuiltinProtocol::Icmpv6 => network::icmpv6(fields),
        BuiltinProtocol::Tcp => transport::tcp(fields),
        BuiltinProtocol::Udp => transport::udp(fields),
        BuiltinProtocol::Sctp => transport::sctp(fields),
        BuiltinProtocol::Dns => application::dns(fields),
        BuiltinProtocol::Http => application::http(fields),
        BuiltinProtocol::Tls => application::tls(fields),
        _ => None,
    }
}

/// The innermost endpoints followed by the detail of the innermost layer that has one.
pub(crate) fn summarize_packet(packet: &Packet) -> String {
    let endpoints = endpoints(packet);
    let detail = packet.layers.iter().rev().find_map(layer_detail);
    match (endpoints, detail) {
        (Some(endpoints), Some(detail)) => format!("{endpoints} {detail}"),
        (Some(text), None) | (None, Some(text)) => text,
        (None, None) => String::new(),
    }
}

enum EndpointPair {
    Ip {
        source: String,
        destination: String,
        is_v6: bool,
        ports: Option<(u64, u64)>,
    },
    Plain {
        source: String,
        destination: String,
    },
}

/// Selects the innermost endpoint pair across IP, ARP, and Ethernet layers, attaching ports only
/// from a transport layer inside that IP layer so tunnels never mix outer and inner endpoints.
fn endpoints(packet: &Packet) -> Option<String> {
    let mut current: Option<EndpointPair> = None;
    for layer in &packet.layers {
        let fields = &layer.fields;
        match BuiltinProtocol::from_name(&layer.protocol) {
            Some(protocol @ (BuiltinProtocol::Ipv4 | BuiltinProtocol::Ipv6)) => {
                if let Some((source, destination)) = pair(fields, "source", "destination") {
                    current = Some(EndpointPair::Ip {
                        source,
                        destination,
                        is_v6: protocol == BuiltinProtocol::Ipv6,
                        ports: None,
                    });
                }
            }
            Some(BuiltinProtocol::Tcp | BuiltinProtocol::Udp | BuiltinProtocol::Sctp) => {
                if let (Some(EndpointPair::Ip { ports, .. }), Some(source), Some(destination)) = (
                    &mut current,
                    unsigned(fields, "source_port"),
                    unsigned(fields, "destination_port"),
                ) {
                    *ports = Some((source, destination));
                }
            }
            Some(BuiltinProtocol::Arp) => {
                if let Some((source, destination)) =
                    pair(fields, "sender_protocol", "target_protocol")
                {
                    current = Some(EndpointPair::Plain {
                        source,
                        destination,
                    });
                }
            }
            Some(BuiltinProtocol::Ethernet) => {
                if let Some((source, destination)) = pair(fields, "source", "destination") {
                    current = Some(EndpointPair::Plain {
                        source,
                        destination,
                    });
                }
            }
            _ => {}
        }
    }
    match current? {
        EndpointPair::Ip {
            source,
            destination,
            is_v6: true,
            ports: Some((sport, dport)),
        } => Some(format!("[{source}]:{sport} -> [{destination}]:{dport}")),
        EndpointPair::Ip {
            source,
            destination,
            is_v6: false,
            ports: Some((sport, dport)),
        } => Some(format!("{source}:{sport} -> {destination}:{dport}")),
        EndpointPair::Ip {
            source,
            destination,
            ports: None,
            ..
        }
        | EndpointPair::Plain {
            source,
            destination,
        } => Some(format!("{source} -> {destination}")),
    }
}

fn layer_detail(layer: &Layer) -> Option<String> {
    let fields = &layer.fields;
    let Some(protocol) = BuiltinProtocol::from_name(&layer.protocol) else {
        return Some(terminal_safe(&layer.protocol));
    };
    let (label, summary) = match protocol {
        BuiltinProtocol::Http => ("HTTP", application::http(fields)?),
        BuiltinProtocol::Dns => ("DNS", application::dns(fields)?),
        BuiltinProtocol::Tls => ("TLS", application::tls(fields)?),
        BuiltinProtocol::Tcp => return Some(format!("TCP{}", transport::tcp_detail(fields))),
        BuiltinProtocol::Udp => return Some(transport::udp_detail(fields)),
        BuiltinProtocol::Sctp => return Some(transport::sctp_detail(fields)),
        BuiltinProtocol::Icmpv4 => ("ICMPv4", network::icmpv4(fields)?),
        BuiltinProtocol::Icmpv6 => ("ICMPv6", network::icmpv6(fields)?),
        BuiltinProtocol::Arp => ("ARP", link::arp_detail(fields)?),
        BuiltinProtocol::Ethernet
        | BuiltinProtocol::Ipv4
        | BuiltinProtocol::Ipv6
        | BuiltinProtocol::Raw
        | BuiltinProtocol::Padding => return None,
        _ => return Some(terminal_safe(&layer.protocol)),
    };
    Some(format!("{label} {summary}"))
}

fn unsigned(fields: &Fields, name: &str) -> Option<u64> {
    fields.get(name).and_then(Value::as_u64)
}

fn boolean(fields: &Fields, name: &str) -> Option<bool> {
    fields.get(name).and_then(Value::as_bool)
}

fn text<'a>(fields: &'a Fields, name: &str) -> Option<&'a str> {
    match fields.get(name) {
        Some(Value::Text(value)) => Some(value),
        _ => None,
    }
}

fn display(fields: &Fields, name: &str) -> Option<String> {
    fields.get(name).map(ToString::to_string)
}

fn pair(fields: &Fields, first: &str, second: &str) -> Option<(String, String)> {
    Some((display(fields, first)?, display(fields, second)?))
}

fn joined(parts: Vec<String>) -> Option<String> {
    (!parts.is_empty()).then(|| parts.join(" "))
}
