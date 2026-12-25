// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod application;
mod link;
mod network;
mod transport;

#[cfg(test)]
mod tests;

use std::borrow::Cow;
#[cfg(test)]
use std::collections::BTreeMap;

#[cfg(test)]
use packetcraftr_core::document;
use packetcraftr_core::field::Value;
use packetcraftr_core::layer::Layer;
use packetcraftr_core::packet::Packet;
use packetcraftr_core::protocol::BuiltinProtocol;

use crate::terminal::terminal_safe;

#[cfg(test)]
type Fields = BTreeMap<String, Value>;

pub(super) trait FieldLookup {
    fn get(&self, name: &str) -> Option<Cow<'_, Value>>;
}

impl FieldLookup for dyn Layer + '_ {
    fn get(&self, name: &str) -> Option<Cow<'_, Value>> {
        self.field(name).map(Cow::Owned)
    }
}

#[cfg(test)]
impl FieldLookup for Fields {
    fn get(&self, name: &str) -> Option<Cow<'_, Value>> {
        self.get(name).map(Cow::Borrowed)
    }
}

pub(crate) fn summarize_layer(layer: &dyn Layer) -> Option<String> {
    summarize_layer_fields(layer.protocol_id().as_str(), layer)
}

fn summarize_layer_fields(protocol: &str, fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let protocol = BuiltinProtocol::from_name(protocol)?;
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
    let endpoints = endpoints(
        packet
            .iter()
            .map(|layer| (layer.protocol_id().as_str(), layer)),
    );
    let detail = packet
        .iter()
        .rev()
        .find_map(|layer| layer_detail(layer.protocol_id().as_str(), layer));
    combine(endpoints, detail)
}

#[cfg(test)]
fn summarize_document_layer(layer: &document::Layer) -> Option<String> {
    summarize_layer_fields(&layer.protocol, &layer.fields)
}

#[cfg(test)]
fn summarize_document_packet(packet: &document::Packet) -> String {
    let endpoints = endpoints(
        packet
            .layers
            .iter()
            .map(|layer| (layer.protocol.as_str(), &layer.fields)),
    );
    let detail = packet
        .layers
        .iter()
        .rev()
        .find_map(|layer| layer_detail(&layer.protocol, &layer.fields));
    combine(endpoints, detail)
}

fn combine(endpoints: Option<String>, detail: Option<String>) -> String {
    match (endpoints, detail) {
        (Some(endpoints), Some(detail)) => format!("{endpoints} {detail}"),
        (Some(text), None) | (None, Some(text)) => text,
        (None, None) => String::new(),
    }
}

enum EndpointPair {
    Ip {
        source: Value,
        destination: Value,
        is_v6: bool,
        ports: Option<(u64, u64)>,
    },
    Plain {
        source: Value,
        destination: Value,
    },
}

/// Selects the innermost endpoint pair across IP, ARP, and Ethernet layers, attaching ports only
/// from a transport layer inside that IP layer so tunnels never mix outer and inner endpoints.
fn endpoints<'a, L: FieldLookup + ?Sized + 'a>(
    layers: impl IntoIterator<Item = (&'a str, &'a L)>,
) -> Option<String> {
    let mut current: Option<EndpointPair> = None;
    for (protocol, fields) in layers {
        match BuiltinProtocol::from_name(protocol) {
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

fn layer_detail(protocol_name: &str, fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let Some(protocol) = BuiltinProtocol::from_name(protocol_name) else {
        return Some(terminal_safe(protocol_name));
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
        _ => return Some(terminal_safe(protocol_name)),
    };
    Some(format!("{label} {summary}"))
}

fn unsigned(fields: &(impl FieldLookup + ?Sized), name: &str) -> Option<u64> {
    fields.get(name).as_deref().and_then(Value::as_u64)
}

fn boolean(fields: &(impl FieldLookup + ?Sized), name: &str) -> Option<bool> {
    fields.get(name).as_deref().and_then(Value::as_bool)
}

fn text(fields: &(impl FieldLookup + ?Sized), name: &str) -> Option<String> {
    match fields.get(name)? {
        Cow::Owned(Value::Text(value)) => Some(value),
        Cow::Borrowed(Value::Text(value)) => Some(value.clone()),
        _ => None,
    }
}

fn display(fields: &(impl FieldLookup + ?Sized), name: &str) -> Option<String> {
    fields.get(name).map(|value| value.to_string())
}

fn pair(fields: &(impl FieldLookup + ?Sized), first: &str, second: &str) -> Option<(Value, Value)> {
    Some((
        fields.get(first)?.into_owned(),
        fields.get(second)?.into_owned(),
    ))
}

fn joined(parts: Vec<String>) -> Option<String> {
    (!parts.is_empty()).then(|| parts.join(" "))
}
