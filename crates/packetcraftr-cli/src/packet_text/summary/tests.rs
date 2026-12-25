// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use packetcraftr_core::document::{
    Layer as DocumentLayer, PACKET_DOCUMENT_SCHEMA_V1, Packet as DocumentPacket,
};
use packetcraftr_core::field::WireValue;
use packetcraftr_core::packet::Packet as CorePacket;
use packetcraftr_core::protocol::BuiltinProtocol;
use packetcraftr_core::protocol::link::Ethernet;
use packetcraftr_core::protocol::network::Ipv4;
use packetcraftr_core::protocol::transport::Tcp;

use super::{
    Fields, Value, summarize_document_layer as summarize_layer,
    summarize_document_packet as summarize_packet, summarize_layer as summarize_borrowed_layer,
    summarize_packet as summarize_borrowed_packet,
};

fn layer(protocol: BuiltinProtocol, entries: &[(&str, Value)]) -> DocumentLayer {
    DocumentLayer {
        protocol: protocol.as_str().to_owned(),
        fields: entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
    }
}

fn packet(layers: Vec<DocumentLayer>) -> DocumentPacket {
    DocumentPacket {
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
        Some("ClientHello record=TLS1.2 sni=api\\r\\n.example.test alpn=h2")
    );
}

#[test]
fn falls_back_for_other_protocols_and_builds_packet_summary() {
    let unknown = DocumentLayer {
        protocol: "custom_proto".to_owned(),
        fields: Fields::new(),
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
        "[2001:db8::1]:54321 -> [2001:db8::2]:443 TLS ClientHello record=TLS1.2 sni=api.example.test"
    );
}

fn ipv4_layer(source: [u8; 4], destination: [u8; 4]) -> DocumentLayer {
    layer(
        BuiltinProtocol::Ipv4,
        &[
            ("source", Value::Ipv4(Ipv4Addr::from(source))),
            ("destination", Value::Ipv4(Ipv4Addr::from(destination))),
        ],
    )
}

fn named_layer(protocol: &str) -> DocumentLayer {
    DocumentLayer {
        protocol: protocol.to_owned(),
        fields: Fields::new(),
    }
}

#[test]
fn packet_summary_prefers_the_innermost_detail_over_intermediate_layers() {
    let tcp = layer(
        BuiltinProtocol::Tcp,
        &[
            ("source_port", Value::Unsigned(40000)),
            ("destination_port", Value::Unsigned(80)),
            ("flags", Value::Unsigned(0x02)),
            ("sequence", Value::Unsigned(9)),
        ],
    );
    let fragmented = packet(vec![
        layer(
            BuiltinProtocol::Ipv6,
            &[
                ("source", Value::Ipv6(Ipv6Addr::LOCALHOST)),
                ("destination", Value::Ipv6(Ipv6Addr::UNSPECIFIED)),
            ],
        ),
        named_layer("ipv6_fragment"),
        tcp,
    ]);
    assert_eq!(
        summarize_packet(&fragmented),
        "[::1]:40000 -> [::]:80 TCP [SYN] seq=9"
    );

    let unknown_application = packet(vec![
        ipv4_layer([192, 0, 2, 1], [192, 0, 2, 2]),
        layer(
            BuiltinProtocol::Udp,
            &[
                ("source_port", Value::Unsigned(68)),
                ("destination_port", Value::Unsigned(67)),
            ],
        ),
        named_layer("dhcp"),
    ]);
    assert_eq!(
        summarize_packet(&unknown_application),
        "192.0.2.1:68 -> 192.0.2.2:67 dhcp"
    );
}

#[test]
fn packet_summary_never_pairs_inner_addresses_with_outer_ports() {
    let tunneled = packet(vec![
        ipv4_layer([192, 0, 2, 1], [192, 0, 2, 2]),
        layer(
            BuiltinProtocol::Udp,
            &[
                ("source_port", Value::Unsigned(50000)),
                ("destination_port", Value::Unsigned(4789)),
            ],
        ),
        named_layer("vxlan"),
        ipv4_layer([10, 0, 0, 1], [10, 0, 0, 2]),
        layer(
            BuiltinProtocol::Icmpv4,
            &[("type", Value::Unsigned(8)), ("code", Value::Unsigned(0))],
        ),
    ]);
    assert_eq!(
        summarize_packet(&tunneled),
        "10.0.0.1 -> 10.0.0.2 ICMPv4 echo-request type=8 code=0"
    );
}

#[test]
fn packet_summary_prefers_inner_link_endpoints_over_outer_tunnel_ip() {
    let tunneled_arp = packet(vec![
        ipv4_layer([192, 0, 2, 1], [192, 0, 2, 2]),
        layer(
            BuiltinProtocol::Udp,
            &[
                ("source_port", Value::Unsigned(50000)),
                ("destination_port", Value::Unsigned(4789)),
            ],
        ),
        named_layer("vxlan"),
        layer(
            BuiltinProtocol::Ethernet,
            &[
                ("source", Value::Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])),
                ("destination", Value::Mac([0xff; 6])),
            ],
        ),
        layer(
            BuiltinProtocol::Arp,
            &[
                ("operation", Value::Unsigned(1)),
                ("sender_protocol", Value::Ipv4(Ipv4Addr::new(10, 0, 0, 1))),
                (
                    "sender_hardware",
                    Value::Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
                ),
                ("target_protocol", Value::Ipv4(Ipv4Addr::new(10, 0, 0, 2))),
                ("target_hardware", Value::Mac([0; 6])),
            ],
        ),
    ]);
    assert_eq!(
        summarize_packet(&tunneled_arp),
        "10.0.0.1 -> 10.0.0.2 ARP request sender=00:11:22:33:44:55"
    );

    let tunneled_l2 = packet(vec![
        ipv4_layer([192, 0, 2, 1], [192, 0, 2, 2]),
        layer(
            BuiltinProtocol::Udp,
            &[
                ("source_port", Value::Unsigned(50000)),
                ("destination_port", Value::Unsigned(4789)),
            ],
        ),
        named_layer("vxlan"),
        layer(
            BuiltinProtocol::Ethernet,
            &[
                ("source", Value::Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])),
                (
                    "destination",
                    Value::Mac([0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]),
                ),
            ],
        ),
        named_layer("lldp"),
    ]);
    assert_eq!(
        summarize_packet(&tunneled_l2),
        "00:11:22:33:44:55 -> 01:80:c2:00:00:0e lldp"
    );
}

#[test]
fn tls_summary_labels_offered_selected_and_record_versions() {
    let client_hello = layer(
        BuiltinProtocol::Tls,
        &[
            ("handshake_type", Value::Unsigned(1)),
            ("version", Value::Unsigned(0x0301)),
            (
                "supported_versions",
                Value::List(vec![
                    Value::Unsigned(0x3a3a),
                    Value::Unsigned(0x0304),
                    Value::Unsigned(0x0303),
                ]),
            ),
        ],
    );
    assert_eq!(
        summarize_layer(&client_hello).as_deref(),
        Some("ClientHello offers=TLS1.3,TLS1.2")
    );

    let server_hello = layer(
        BuiltinProtocol::Tls,
        &[
            ("handshake_type", Value::Unsigned(2)),
            ("version", Value::Unsigned(0x0303)),
            ("selected_version", Value::Unsigned(0x0304)),
        ],
    );
    assert_eq!(
        summarize_layer(&server_hello).as_deref(),
        Some("ServerHello TLS1.3")
    );
}

#[test]
fn borrowed_packet_and_layer_summaries_match_document_summaries() {
    let mut core_packet = CorePacket::default();
    core_packet.push(Ethernet {
        source: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        destination: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        ether_type: WireValue::Exact(0x0800),
    });
    core_packet.push(Ipv4 {
        source: Ipv4Addr::new(192, 0, 2, 1),
        destination: Ipv4Addr::new(198, 51, 100, 2),
        ttl: 64,
        total_length: WireValue::Exact(40),
        ..Default::default()
    });
    core_packet.push(Tcp {
        source_port: 40000,
        destination_port: 443,
        flags: 0x12,
        sequence: 1000,
        acknowledgment: 500,
        window: 8192,
        ..Default::default()
    });

    let doc_packet = DocumentPacket::from_packet(&core_packet);
    assert_eq!(
        summarize_borrowed_packet(&core_packet),
        summarize_packet(&doc_packet)
    );
    for (borrowed_layer, doc_layer) in core_packet.iter().zip(&doc_packet.layers) {
        assert_eq!(
            summarize_borrowed_layer(borrowed_layer),
            summarize_layer(doc_layer)
        );
    }
}
