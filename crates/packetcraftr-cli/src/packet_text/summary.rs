// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::fmt::Write as _;

use packetcraftr_core::document::{Layer, Packet};
use packetcraftr_core::field::Value;
use packetcraftr_core::protocol::BuiltinProtocol;

use crate::terminal::terminal_safe;

const TCP_FLAG_NAMES: &[(u64, &str)] = &[
    (0x001, "FIN"),
    (0x002, "SYN"),
    (0x004, "RST"),
    (0x008, "PSH"),
    (0x010, "ACK"),
    (0x020, "URG"),
    (0x040, "ECE"),
    (0x080, "CWR"),
    (0x100, "NS"),
];

pub(crate) fn summarize_layer(layer: &Layer) -> Option<String> {
    let protocol = BuiltinProtocol::from_name(&layer.protocol)?;
    let fields = &layer.fields;
    match protocol {
        BuiltinProtocol::Ethernet => summarize_ethernet(fields),
        BuiltinProtocol::Arp => summarize_arp(fields),
        BuiltinProtocol::Ipv4 => summarize_ipv4(fields),
        BuiltinProtocol::Ipv6 => summarize_ipv6(fields),
        BuiltinProtocol::Icmpv4 => summarize_icmpv4(fields),
        BuiltinProtocol::Icmpv6 => summarize_icmpv6(fields),
        BuiltinProtocol::Tcp => summarize_tcp(fields),
        BuiltinProtocol::Udp => summarize_udp(fields),
        BuiltinProtocol::Sctp => summarize_sctp(fields),
        BuiltinProtocol::Dns => summarize_dns(fields),
        BuiltinProtocol::Http => summarize_http(fields),
        BuiltinProtocol::Tls => summarize_tls(fields),
        _ => None,
    }
}

pub(crate) fn summarize_packet(packet: &Packet) -> String {
    let mut parts = Vec::new();
    if let Some(endpoints) = format_endpoints(packet) {
        parts.push(endpoints);
    }
    if let Some(detail) = format_highest_detail(packet) {
        parts.push(detail);
    }
    parts.join(" ")
}

fn format_endpoints(packet: &Packet) -> Option<String> {
    let mut ip_pair: Option<(String, String, bool)> = None;
    let mut link_pair: Option<(String, String)> = None;
    let mut ports: Option<(u64, u64)> = None;

    for layer in &packet.layers {
        match BuiltinProtocol::from_name(&layer.protocol) {
            Some(BuiltinProtocol::Ipv4) => {
                if let (Some(src), Some(dst)) = (
                    display_field(&layer.fields, "source"),
                    display_field(&layer.fields, "destination"),
                ) {
                    ip_pair = Some((src, dst, false));
                }
            }
            Some(BuiltinProtocol::Ipv6) => {
                if let (Some(src), Some(dst)) = (
                    display_field(&layer.fields, "source"),
                    display_field(&layer.fields, "destination"),
                ) {
                    ip_pair = Some((src, dst, true));
                }
            }
            Some(BuiltinProtocol::Tcp | BuiltinProtocol::Udp | BuiltinProtocol::Sctp) => {
                if let (Some(sport), Some(dport)) = (
                    u64_field(&layer.fields, "source_port"),
                    u64_field(&layer.fields, "destination_port"),
                ) {
                    ports = Some((sport, dport));
                }
            }
            Some(BuiltinProtocol::Arp) => {
                if let (Some(src), Some(dst)) = (
                    display_field(&layer.fields, "sender_protocol"),
                    display_field(&layer.fields, "target_protocol"),
                ) {
                    link_pair = Some((src, dst));
                }
            }
            Some(BuiltinProtocol::Ethernet) if link_pair.is_none() => {
                if let (Some(src), Some(dst)) = (
                    display_field(&layer.fields, "source"),
                    display_field(&layer.fields, "destination"),
                ) {
                    link_pair = Some((src, dst));
                }
            }
            _ => {}
        }
    }

    if let Some((src, dst, is_v6)) = ip_pair {
        return Some(match ports {
            Some((sport, dport)) if is_v6 => format!("[{src}]:{sport} -> [{dst}]:{dport}"),
            Some((sport, dport)) => format!("{src}:{sport} -> {dst}:{dport}"),
            None => format!("{src} -> {dst}"),
        });
    }
    link_pair.map(|(src, dst)| format!("{src} -> {dst}"))
}

fn format_highest_detail(packet: &Packet) -> Option<String> {
    let mut app_detail: Option<String> = None;
    let mut transport_detail: Option<String> = None;
    let mut icmp_or_arp_detail: Option<String> = None;
    let mut fallback_protocol: Option<String> = None;

    for layer in &packet.layers {
        match BuiltinProtocol::from_name(&layer.protocol) {
            Some(BuiltinProtocol::Http) => {
                if let Some(summary) = summarize_http(&layer.fields) {
                    app_detail = Some(format!("HTTP {summary}"));
                }
            }
            Some(BuiltinProtocol::Dns) => {
                if let Some(summary) = summarize_dns(&layer.fields) {
                    app_detail = Some(format!("DNS {summary}"));
                }
            }
            Some(BuiltinProtocol::Tls) => {
                if let Some(summary) = summarize_tls(&layer.fields) {
                    app_detail = Some(format!("TLS {summary}"));
                }
            }
            Some(BuiltinProtocol::Tcp) => {
                transport_detail = Some(summarize_tcp_detail(&layer.fields));
            }
            Some(BuiltinProtocol::Udp) => {
                transport_detail = Some(summarize_udp_detail(&layer.fields));
            }
            Some(BuiltinProtocol::Sctp) => {
                transport_detail = Some(summarize_sctp_detail(&layer.fields));
            }
            Some(BuiltinProtocol::Icmpv4) => {
                if let Some(summary) = summarize_icmpv4(&layer.fields) {
                    icmp_or_arp_detail = Some(format!("ICMPv4 {summary}"));
                }
            }
            Some(BuiltinProtocol::Icmpv6) => {
                if let Some(summary) = summarize_icmpv6(&layer.fields) {
                    icmp_or_arp_detail = Some(format!("ICMPv6 {summary}"));
                }
            }
            Some(BuiltinProtocol::Arp) => {
                if let Some(summary) = summarize_arp_detail(&layer.fields) {
                    icmp_or_arp_detail = Some(format!("ARP {summary}"));
                }
            }
            Some(
                BuiltinProtocol::Ethernet
                | BuiltinProtocol::Ipv4
                | BuiltinProtocol::Ipv6
                | BuiltinProtocol::Raw
                | BuiltinProtocol::Padding,
            ) => {}
            _ => {
                fallback_protocol = Some(terminal_safe(&layer.protocol));
            }
        }
    }

    app_detail
        .or(fallback_protocol)
        .or(transport_detail)
        .or(icmp_or_arp_detail)
}

fn summarize_ethernet(fields: &BTreeMap<String, Value>) -> Option<String> {
    let src = display_field(fields, "source")?;
    let dst = display_field(fields, "destination")?;
    let mut out = format!("{src} -> {dst}");
    if let Some(ether_type) = u64_field(fields, "ether_type") {
        let _ = write!(out, " ethertype=0x{ether_type:04x}");
    }
    Some(out)
}

fn summarize_arp(fields: &BTreeMap<String, Value>) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(op) = u64_field(fields, "operation") {
        parts.push(arp_operation_name(op));
    }
    match (
        display_field(fields, "sender_protocol"),
        display_field(fields, "sender_hardware"),
        display_field(fields, "target_protocol"),
        display_field(fields, "target_hardware"),
    ) {
        (Some(sp), Some(sh), Some(tp), Some(th)) => {
            parts.push(format!("{sp} ({sh}) -> {tp} ({th})"));
        }
        (Some(sp), _, Some(tp), _) => {
            parts.push(format!("{sp} -> {tp}"));
        }
        _ => {}
    }
    non_empty_join(parts)
}

fn summarize_arp_detail(fields: &BTreeMap<String, Value>) -> Option<String> {
    let op = u64_field(fields, "operation").map(arp_operation_name);
    let sender_hw = display_field(fields, "sender_hardware");
    match (op, sender_hw) {
        (Some(op), Some(hw)) => Some(format!("{op} sender={hw}")),
        (Some(op), None) => Some(op),
        (None, Some(hw)) => Some(format!("sender={hw}")),
        (None, None) => None,
    }
}

fn arp_operation_name(op: u64) -> String {
    match op {
        1 => String::from("request"),
        2 => String::from("reply"),
        other => format!("op={other}"),
    }
}

fn summarize_ipv4(fields: &BTreeMap<String, Value>) -> Option<String> {
    let src = display_field(fields, "source")?;
    let dst = display_field(fields, "destination")?;
    let mut out = format!("{src} -> {dst}");
    if let Some(ttl) = u64_field(fields, "ttl") {
        let _ = write!(out, " ttl={ttl}");
    }
    if let Some(len) = u64_field(fields, "total_length") {
        let _ = write!(out, " len={len}");
    }
    Some(out)
}

fn summarize_ipv6(fields: &BTreeMap<String, Value>) -> Option<String> {
    let src = display_field(fields, "source")?;
    let dst = display_field(fields, "destination")?;
    let mut out = format!("{src} -> {dst}");
    if let Some(hlim) = u64_field(fields, "hop_limit") {
        let _ = write!(out, " hlim={hlim}");
    }
    if let Some(len) = u64_field(fields, "payload_length") {
        let _ = write!(out, " len={len}");
    }
    Some(out)
}

fn summarize_icmpv4(fields: &BTreeMap<String, Value>) -> Option<String> {
    let msg_type = u64_field(fields, "type")?;
    let code = u64_field(fields, "code")?;
    let mut out = String::new();
    if let Some(name) = icmpv4_type_name(msg_type) {
        let _ = write!(out, "{name} ");
    }
    let _ = write!(out, "type={msg_type} code={code}");
    if matches!(msg_type, 0 | 8 | 13 | 14 | 15 | 16) {
        append_icmp_id_seq(&mut out, fields);
    } else if msg_type == 3 && code == 4 {
        if let Some(mtu) = u64_field(fields, "mtu") {
            let _ = write!(out, " mtu={mtu}");
        }
    } else if msg_type == 5
        && let Some(gateway) = display_field(fields, "gateway")
    {
        let _ = write!(out, " gw={gateway}");
    }
    Some(out)
}

fn summarize_icmpv6(fields: &BTreeMap<String, Value>) -> Option<String> {
    let msg_type = u64_field(fields, "type")?;
    let code = u64_field(fields, "code")?;
    let mut out = String::new();
    if let Some(name) = icmpv6_type_name(msg_type) {
        let _ = write!(out, "{name} ");
    }
    let _ = write!(out, "type={msg_type} code={code}");
    if matches!(msg_type, 128 | 129) {
        append_icmp_id_seq(&mut out, fields);
    } else if msg_type == 2
        && let Some(mtu) = u64_field(fields, "mtu")
    {
        let _ = write!(out, " mtu={mtu}");
    }
    Some(out)
}

fn append_icmp_id_seq(out: &mut String, fields: &BTreeMap<String, Value>) {
    if let Some(id) = u64_field(fields, "identifier") {
        let _ = write!(out, " id={id}");
    }
    if let Some(seq) = u64_field(fields, "sequence") {
        let _ = write!(out, " seq={seq}");
    }
}

const fn icmpv4_type_name(msg_type: u64) -> Option<&'static str> {
    match msg_type {
        0 => Some("echo-reply"),
        3 => Some("dest-unreach"),
        5 => Some("redirect"),
        8 => Some("echo-request"),
        11 => Some("time-exceeded"),
        12 => Some("param-problem"),
        _ => None,
    }
}

const fn icmpv6_type_name(msg_type: u64) -> Option<&'static str> {
    match msg_type {
        1 => Some("dest-unreach"),
        2 => Some("packet-too-big"),
        3 => Some("time-exceeded"),
        4 => Some("param-problem"),
        128 => Some("echo-request"),
        129 => Some("echo-reply"),
        133 => Some("router-solicit"),
        134 => Some("router-advert"),
        135 => Some("neighbor-solicit"),
        136 => Some("neighbor-advert"),
        _ => None,
    }
}

fn summarize_tcp(fields: &BTreeMap<String, Value>) -> Option<String> {
    let sport = u64_field(fields, "source_port")?;
    let dport = u64_field(fields, "destination_port")?;
    let mut out = format!("{sport} -> {dport}");
    append_tcp_flags_and_seq(&mut out, fields);
    Some(out)
}

fn summarize_tcp_detail(fields: &BTreeMap<String, Value>) -> String {
    let mut out = String::from("TCP");
    append_tcp_flags_and_seq(&mut out, fields);
    out
}

fn append_tcp_flags_and_seq(out: &mut String, fields: &BTreeMap<String, Value>) {
    let flags = u64_field(fields, "flags");
    if let Some(bits) = flags {
        let _ = write!(out, " [{}]", format_tcp_flags(bits));
    }
    if let Some(seq) = u64_field(fields, "sequence") {
        let _ = write!(out, " seq={seq}");
    }
    if let Some(ack) = u64_field(fields, "acknowledgment")
        && (flags.is_some_and(|bits| bits & 0x010 != 0) || ack != 0)
    {
        let _ = write!(out, " ack={ack}");
    }
    if let Some(win) = u64_field(fields, "window") {
        let _ = write!(out, " win={win}");
    }
}

fn format_tcp_flags(bits: u64) -> String {
    let names = TCP_FLAG_NAMES
        .iter()
        .filter_map(|&(mask, name)| (bits & mask != 0).then_some(name))
        .collect::<Vec<_>>();
    if names.is_empty() {
        String::from("NONE")
    } else {
        names.join(",")
    }
}

fn summarize_udp(fields: &BTreeMap<String, Value>) -> Option<String> {
    let sport = u64_field(fields, "source_port")?;
    let dport = u64_field(fields, "destination_port")?;
    let mut out = format!("{sport} -> {dport}");
    if let Some(len) = u64_field(fields, "length") {
        let _ = write!(out, " len={len}");
    }
    Some(out)
}

fn summarize_udp_detail(fields: &BTreeMap<String, Value>) -> String {
    match u64_field(fields, "length") {
        Some(len) => format!("UDP len={len}"),
        None => String::from("UDP"),
    }
}

fn summarize_sctp(fields: &BTreeMap<String, Value>) -> Option<String> {
    let sport = u64_field(fields, "source_port")?;
    let dport = u64_field(fields, "destination_port")?;
    let mut out = format!("{sport} -> {dport}");
    if let Some(vtag) = u64_field(fields, "verification_tag") {
        let _ = write!(out, " vtag=0x{vtag:08x}");
    }
    Some(out)
}

fn summarize_sctp_detail(fields: &BTreeMap<String, Value>) -> String {
    match u64_field(fields, "verification_tag") {
        Some(vtag) => format!("SCTP vtag=0x{vtag:08x}"),
        None => String::from("SCTP"),
    }
}

fn summarize_dns(fields: &BTreeMap<String, Value>) -> Option<String> {
    let mut parts = Vec::new();
    let is_response = bool_field(fields, "response");
    if let Some(response) = is_response {
        parts.push(if response {
            String::from("response")
        } else {
            String::from("query")
        });
    }
    if let Some(id) = u64_field(fields, "id") {
        parts.push(format!("id=0x{id:04x}"));
    }
    if is_response == Some(true)
        && let Some(rcode) = u64_field(fields, "rcode")
    {
        parts.push(format!("rcode={rcode}"));
    }
    if let Some(qname) = first_dns_question_name(fields) {
        parts.push(format!("q={}", terminal_safe(&qname)));
    }
    if let Some(answers) = u64_field(fields, "answer_count")
        && answers > 0
    {
        parts.push(format!("answers={answers}"));
    }
    non_empty_join(parts)
}

fn first_dns_question_name(fields: &BTreeMap<String, Value>) -> Option<String> {
    if let Some(Value::List(questions)) = fields.get("questions")
        && let Some(Value::Object(first)) = questions.first()
        && let Some(name) = first.get("name")
    {
        return Some(name.to_string());
    }
    if let Some(Value::List(qnames)) = fields.get("qname")
        && let Some(first) = qnames.first()
    {
        return Some(first.to_string());
    }
    None
}

fn summarize_http(fields: &BTreeMap<String, Value>) -> Option<String> {
    let version = text_field(fields, "version").map(terminal_safe);
    if let Some(method) = text_field(fields, "method") {
        let mut parts = vec![terminal_safe(method)];
        if let Some(target) = bytes_or_text_field(fields, "target") {
            parts.push(terminal_safe(&target));
        }
        if let Some(version) = version {
            parts.push(version);
        }
        return Some(parts.join(" "));
    }
    if let Some(status) = u64_field(fields, "status") {
        return Some(match version {
            Some(version) => format!("{version} {status}"),
            None => format!("status={status}"),
        });
    }
    version
}

fn summarize_tls(fields: &BTreeMap<String, Value>) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(handshake) = u64_field(fields, "handshake_type") {
        parts.push(tls_handshake_name(handshake));
    } else if let Some(content_type) = u64_field(fields, "content_type") {
        parts.push(tls_content_type_name(content_type));
    }
    if let Some(version) =
        u64_field(fields, "selected_version").or_else(|| u64_field(fields, "version"))
    {
        parts.push(tls_version_name(version));
    }
    if let Some(sni) = text_field(fields, "sni") {
        parts.push(format!("sni={}", terminal_safe(sni)));
    }
    if let Some(Value::List(alpns)) = fields.get("alpn")
        && !alpns.is_empty()
    {
        let joined = alpns
            .iter()
            .map(|value| terminal_safe(&value.to_string()))
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("alpn={joined}"));
    }
    if bool_field(fields, "incomplete") == Some(true) {
        parts.push(String::from("incomplete"));
    }
    non_empty_join(parts)
}

fn tls_content_type_name(content_type: u64) -> String {
    match content_type {
        20 => String::from("change-cipher-spec"),
        21 => String::from("alert"),
        22 => String::from("handshake"),
        23 => String::from("application-data"),
        other => format!("type={other}"),
    }
}

fn tls_handshake_name(handshake_type: u64) -> String {
    match handshake_type {
        1 => String::from("ClientHello"),
        2 => String::from("ServerHello"),
        11 => String::from("Certificate"),
        12 => String::from("ServerKeyExchange"),
        14 => String::from("ServerHelloDone"),
        16 => String::from("ClientKeyExchange"),
        20 => String::from("Finished"),
        other => format!("handshake={other}"),
    }
}

fn tls_version_name(version: u64) -> String {
    match version {
        0x0300 => String::from("SSL3.0"),
        0x0301 => String::from("TLS1.0"),
        0x0302 => String::from("TLS1.1"),
        0x0303 => String::from("TLS1.2"),
        0x0304 => String::from("TLS1.3"),
        other => format!("0x{other:04x}"),
    }
}

fn u64_field(fields: &BTreeMap<String, Value>, name: &str) -> Option<u64> {
    fields.get(name).and_then(Value::as_u64)
}

fn bool_field(fields: &BTreeMap<String, Value>, name: &str) -> Option<bool> {
    fields.get(name).and_then(Value::as_bool)
}

fn text_field<'a>(fields: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a str> {
    match fields.get(name) {
        Some(Value::Text(value)) => Some(value.as_str()),
        _ => None,
    }
}

fn bytes_or_text_field(fields: &BTreeMap<String, Value>, name: &str) -> Option<String> {
    match fields.get(name) {
        Some(Value::Text(value)) => Some(value.clone()),
        Some(Value::Bytes(bytes)) => Some(String::from_utf8_lossy(bytes).into_owned()),
        _ => None,
    }
}

fn display_field(fields: &BTreeMap<String, Value>, name: &str) -> Option<String> {
    fields.get(name).map(ToString::to_string)
}

fn non_empty_join(parts: Vec<String>) -> Option<String> {
    (!parts.is_empty()).then(|| parts.join(" "))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use bytes::Bytes;
    use packetcraftr_core::document::PACKET_DOCUMENT_SCHEMA_V1;

    use super::*;

    fn layer(protocol: BuiltinProtocol, entries: &[(&str, Value)]) -> Layer {
        Layer {
            protocol: protocol.as_str().to_owned(),
            fields: entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        }
    }

    fn packet(layers: Vec<Layer>) -> Packet {
        Packet {
            schema: PACKET_DOCUMENT_SCHEMA_V1.to_owned(),
            layers,
        }
    }

    #[test]
    fn summarizes_link_and_network_layers() {
        let eth = layer(
            BuiltinProtocol::Ethernet,
            &[
                ("source", Value::Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])),
                (
                    "destination",
                    Value::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
                ),
                ("ether_type", Value::Unsigned(0x0800)),
            ],
        );
        assert_eq!(
            summarize_layer(&eth).as_deref(),
            Some("00:11:22:33:44:55 -> aa:bb:cc:dd:ee:ff ethertype=0x0800")
        );

        let arp = layer(
            BuiltinProtocol::Arp,
            &[
                ("operation", Value::Unsigned(1)),
                ("sender_protocol", Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
                (
                    "sender_hardware",
                    Value::Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
                ),
                ("target_protocol", Value::Ipv4(Ipv4Addr::new(192, 0, 2, 2))),
                ("target_hardware", Value::Mac([0; 6])),
            ],
        );
        assert_eq!(
            summarize_layer(&arp).as_deref(),
            Some("request 192.0.2.1 (00:11:22:33:44:55) -> 192.0.2.2 (00:00:00:00:00:00)")
        );

        let ipv4 = layer(
            BuiltinProtocol::Ipv4,
            &[
                ("source", Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
                ("destination", Value::Ipv4(Ipv4Addr::new(198, 51, 100, 2))),
                ("ttl", Value::Unsigned(64)),
                ("total_length", Value::Unsigned(40)),
            ],
        );
        assert_eq!(
            summarize_layer(&ipv4).as_deref(),
            Some("192.0.2.1 -> 198.51.100.2 ttl=64 len=40")
        );

        let ipv6 = layer(
            BuiltinProtocol::Ipv6,
            &[
                (
                    "source",
                    Value::Ipv6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
                ),
                (
                    "destination",
                    Value::Ipv6("2001:db8::2".parse::<Ipv6Addr>().unwrap()),
                ),
                ("hop_limit", Value::Unsigned(64)),
            ],
        );
        assert_eq!(
            summarize_layer(&ipv6).as_deref(),
            Some("2001:db8::1 -> 2001:db8::2 hlim=64")
        );
    }

    #[test]
    fn summarizes_icmp_and_transport_layers() {
        let icmp4 = layer(
            BuiltinProtocol::Icmpv4,
            &[
                ("type", Value::Unsigned(8)),
                ("code", Value::Unsigned(0)),
                ("identifier", Value::Unsigned(42)),
                ("sequence", Value::Unsigned(1)),
            ],
        );
        assert_eq!(
            summarize_layer(&icmp4).as_deref(),
            Some("echo-request type=8 code=0 id=42 seq=1")
        );

        let icmp6 = layer(
            BuiltinProtocol::Icmpv6,
            &[
                ("type", Value::Unsigned(129)),
                ("code", Value::Unsigned(0)),
                ("identifier", Value::Unsigned(7)),
                ("sequence", Value::Unsigned(3)),
            ],
        );
        assert_eq!(
            summarize_layer(&icmp6).as_deref(),
            Some("echo-reply type=129 code=0 id=7 seq=3")
        );

        let tcp = layer(
            BuiltinProtocol::Tcp,
            &[
                ("source_port", Value::Unsigned(40000)),
                ("destination_port", Value::Unsigned(80)),
                ("flags", Value::Unsigned(0x12)),
                ("sequence", Value::Unsigned(1000)),
                ("acknowledgment", Value::Unsigned(500)),
                ("window", Value::Unsigned(8192)),
            ],
        );
        assert_eq!(
            summarize_layer(&tcp).as_deref(),
            Some("40000 -> 80 [SYN,ACK] seq=1000 ack=500 win=8192")
        );

        let udp = layer(
            BuiltinProtocol::Udp,
            &[
                ("source_port", Value::Unsigned(53)),
                ("destination_port", Value::Unsigned(49152)),
                ("length", Value::Unsigned(105)),
            ],
        );
        assert_eq!(
            summarize_layer(&udp).as_deref(),
            Some("53 -> 49152 len=105")
        );

        let sctp = layer(
            BuiltinProtocol::Sctp,
            &[
                ("source_port", Value::Unsigned(5000)),
                ("destination_port", Value::Unsigned(5001)),
                ("verification_tag", Value::Unsigned(0x0102_0304)),
            ],
        );
        assert_eq!(
            summarize_layer(&sctp).as_deref(),
            Some("5000 -> 5001 vtag=0x01020304")
        );
    }

    #[test]
    fn summarizes_application_layers_and_escapes_untrusted_text() {
        let http = layer(
            BuiltinProtocol::Http,
            &[
                ("method", Value::Text("GET".to_owned())),
                (
                    "target",
                    Value::Bytes(Bytes::from_static(b"/path\x1b[31m\nfake")),
                ),
                ("version", Value::Text("HTTP/1.1".to_owned())),
            ],
        );
        let http_summary = summarize_layer(&http).unwrap();
        assert_eq!(http_summary, "GET /path\\u{1b}[31m\\nfake HTTP/1.1");

        let dns = layer(
            BuiltinProtocol::Dns,
            &[
                ("response", Value::Bool(true)),
                ("id", Value::Unsigned(0x1234)),
                ("rcode", Value::Unsigned(0)),
                ("answer_count", Value::Unsigned(1)),
                (
                    "qname",
                    Value::List(vec![Value::Text("evil\u{202e}.test.".to_owned())]),
                ),
            ],
        );
        assert_eq!(
            summarize_layer(&dns).as_deref(),
            Some("response id=0x1234 rcode=0 q=evil\\u{202e}.test. answers=1")
        );

        let tls = layer(
            BuiltinProtocol::Tls,
            &[
                ("content_type", Value::Unsigned(22)),
                ("handshake_type", Value::Unsigned(1)),
                ("version", Value::Unsigned(0x0303)),
                ("sni", Value::Text("api\r\n.example.test".to_owned())),
                ("alpn", Value::List(vec![Value::Text("h2".to_owned())])),
            ],
        );
        assert_eq!(
            summarize_layer(&tls).as_deref(),
            Some("ClientHello TLS1.2 sni=api\\r\\n.example.test alpn=h2")
        );
    }

    #[test]
    fn falls_back_for_other_protocols_and_builds_packet_summary() {
        let unknown = Layer {
            protocol: "custom_proto".to_owned(),
            fields: BTreeMap::new(),
        };
        assert_eq!(summarize_layer(&unknown), None);

        let pkt = packet(vec![
            layer(
                BuiltinProtocol::Ipv6,
                &[
                    (
                        "source",
                        Value::Ipv6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
                    ),
                    (
                        "destination",
                        Value::Ipv6("2001:db8::2".parse::<Ipv6Addr>().unwrap()),
                    ),
                    ("hop_limit", Value::Unsigned(64)),
                ],
            ),
            layer(
                BuiltinProtocol::Tcp,
                &[
                    ("source_port", Value::Unsigned(54321)),
                    ("destination_port", Value::Unsigned(443)),
                    ("flags", Value::Unsigned(0x10)),
                    ("sequence", Value::Unsigned(1001)),
                    ("acknowledgment", Value::Unsigned(5001)),
                    ("window", Value::Unsigned(64240)),
                ],
            ),
            layer(
                BuiltinProtocol::Tls,
                &[
                    ("content_type", Value::Unsigned(22)),
                    ("handshake_type", Value::Unsigned(1)),
                    ("version", Value::Unsigned(0x0303)),
                    ("sni", Value::Text("api.example.test".to_owned())),
                ],
            ),
        ]);
        assert_eq!(
            summarize_packet(&pkt),
            "[2001:db8::1]:54321 -> [2001:db8::2]:443 TLS ClientHello TLS1.2 sni=api.example.test"
        );
    }
}
