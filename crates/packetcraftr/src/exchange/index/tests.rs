// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use packetcraftr_core::{
    build, codec, decode,
    field::WireValue,
    frame::{Frame, LinkType},
    layer::Raw,
    matcher::{Match, ResponseMatcher},
    packet::Packet,
    protocol::{
        builtin,
        link::{Arp, Ethernet},
        network::{HopByHop, Icmpv4, Ipv4, Ipv6},
        transport::{Tcp, Udp},
    },
    registry::Registry,
};
use packetcraftr_netio::capture::Captured;

use super::CandidateIndex;
use crate::clock::Clock;
use crate::evidence::SentPacket;
use crate::exchange::{Accumulator, Collection, ProcessContext, ProcessOutcome, Window};

fn build_packet(registry: &Arc<Registry>, packet: Packet) -> build::BuiltPacket {
    build::Builder::new(Arc::clone(registry))
        .build(
            packet,
            codec::Addresses::default(),
            build::Options::default(),
        )
        .unwrap()
}

fn decode_packet(
    registry: &Arc<Registry>,
    packet: Packet,
    link_type: LinkType,
) -> decode::DecodedPacket {
    let built = build_packet(registry, packet);
    let frame = Frame::new(Some(SystemTime::UNIX_EPOCH), link_type, built.bytes).unwrap();
    decode::Dissector::new(Arc::clone(registry))
        .decode(frame, decode::Options::default())
        .unwrap()
}

fn tcp_request(source_port: u16, destination_port: u16) -> Packet {
    let mut packet = Packet::default();
    packet.push(Ipv4 {
        source: Ipv4Addr::new(192, 0, 2, 10),
        destination: Ipv4Addr::new(192, 0, 2, 20),
        ..Default::default()
    });
    packet.push(Tcp {
        source_port,
        destination_port,
        sequence: 100,
        flags: Tcp::SYN,
        ..Default::default()
    });
    packet
}

fn tcp_reply(source_port: u16, destination_port: u16) -> Packet {
    let mut packet = Packet::default();
    packet.push(Ipv4 {
        source: Ipv4Addr::new(192, 0, 2, 20),
        destination: Ipv4Addr::new(192, 0, 2, 10),
        ..Default::default()
    });
    packet.push(Tcp {
        source_port: destination_port,
        destination_port: source_port,
        acknowledgment: 101,
        flags: Tcp::SYN | Tcp::ACK,
        ..Default::default()
    });
    packet
}

fn udp_request(source_port: u16, destination_port: u16) -> Packet {
    let mut packet = Packet::default();
    packet.push(Ipv4 {
        source: Ipv4Addr::new(192, 0, 2, 10),
        destination: Ipv4Addr::new(192, 0, 2, 20),
        ..Default::default()
    });
    packet.push(Udp {
        source_port,
        destination_port,
        ..Default::default()
    });
    packet.push(Raw::new(Bytes::from_static(b"probe")));
    packet
}

fn icmp_time_exceeded(registry: &Arc<Registry>, sent: &Packet) -> decode::DecodedPacket {
    let built = build_packet(registry, sent.clone());
    let mut body = vec![0u8; 4];
    body.extend_from_slice(&built.bytes);
    let mut response = Packet::default();
    response.push(Ipv4 {
        source: Ipv4Addr::new(198, 51, 100, 1),
        destination: Ipv4Addr::new(192, 0, 2, 10),
        ..Default::default()
    });
    response.push(Icmpv4 {
        icmp_type: 11,
        code: 0,
        body: Bytes::from(body),
        ..Default::default()
    });
    decode_packet(registry, response, LinkType::RAW)
}

fn arp_frame(sender: Ipv4Addr, target: Ipv4Addr, operation: u16) -> Packet {
    let mut packet = Packet::default();
    packet.push(Ethernet {
        source: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        destination: [0xff; 6],
        ..Default::default()
    });
    packet.push(Arp {
        operation,
        sender_hardware: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        sender_protocol: sender,
        target_hardware: [0x00; 6],
        target_protocol: target,
        ..Default::default()
    });
    packet
}

fn materialized_route(source: IpAddr, destination: IpAddr) -> crate::route::Materialized {
    let decision = packetcraftr_netio::route::Decision {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_mac: None,
        selected_source: Some(source),
        preferred_source: None,
        next_hop: None,
        selection_reason: packetcraftr_netio::route::SelectionReason::OnLink,
        destination_scope: packetcraftr_netio::route::Scope::Link,
        mtu: 1500,
        capability: packetcraftr_netio::link::Capability::Layer3,
        link_type: LinkType::RAW,
    };
    crate::route::Materialized {
        plan: crate::route::Plan {
            decision,
            mode: packetcraftr_netio::link::Mode::Layer3,
            lookup_destination: Some(destination),
            final_destination: Some(destination),
            visited_destinations: vec![destination],
            packet_source: Some(source),
            neighbor_source: None,
            neighbor_target: None,
            destination_mac: None,
            source_mac: None,
            neighbor_vlan_tags: Vec::new(),
            synthesized_ethernet: false,
        },
        neighbor_resolution: None,
    }
}

fn make_sent(registry: &Arc<Registry>, packet: Packet) -> Arc<SentPacket> {
    let built = build_packet(registry, packet);
    let tx = packetcraftr_netio::transmit::Submission::start()
        .complete(built.bytes.len(), built.bytes.clone());
    let route = materialized_route(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
    );
    Arc::new(SentPacket::try_new(built, route, tx).unwrap())
}

#[derive(Debug)]
struct CountingArpMatcher {
    calls: Arc<AtomicUsize>,
}

impl ResponseMatcher for CountingArpMatcher {
    fn matches(&self, request: &Packet, response: &Packet) -> Option<Match> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let req = request.get::<Arp>()?;
        let resp = response.get::<Arp>()?;
        (resp.operation == 2 && resp.sender_protocol == req.target_protocol)
            .then_some(Match::new(200))
    }
}

#[derive(Debug)]
struct CountingTcpMatcher {
    calls: Arc<AtomicUsize>,
}

impl ResponseMatcher for CountingTcpMatcher {
    fn matches(&self, request: &Packet, response: &Packet) -> Option<Match> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let req = request.get::<Tcp>()?;
        let resp = response.get::<Tcp>()?;
        (req.source_port == resp.destination_port && req.destination_port == resp.source_port)
            .then_some(Match::new(220))
    }
}

#[test]
fn lookup_returns_only_matching_bucket_for_builtin_protocols() {
    let registry = builtin::registry();
    let mut index = CandidateIndex::default();
    let count = 256;
    for i in 0..count {
        let built = build_packet(&registry, tcp_request(40_000 + i as u16, 443));
        index.push(&built.packet, &registry);
    }

    let matching = decode_packet(&registry, tcp_reply(40_123, 443), LinkType::RAW);
    let candidates: Vec<usize> = index.lookup(&matching.packet).iter().collect();
    assert_eq!(candidates, vec![123]);

    let unrelated = decode_packet(&registry, tcp_reply(59_999, 80), LinkType::RAW);
    let candidates: Vec<usize> = index.lookup(&unrelated.packet).iter().collect();
    assert!(candidates.is_empty());

    let udp_built = build_packet(&registry, udp_request(50_000, 33_434));
    index.push(&udp_built.packet, &registry);
    let quoted = icmp_time_exceeded(&registry, &udp_built.packet);
    let candidates: Vec<usize> = index.lookup(&quoted.packet).iter().collect();
    assert_eq!(candidates, vec![count]);
}

#[test]
fn non_ip_response_returns_fallback_so_custom_matchers_run() {
    let calls = Arc::new(AtomicUsize::new(0));
    let registry = Arc::new(
        builtin::registry_with(|builder| {
            builder.register_matcher(
                "arp",
                CountingArpMatcher {
                    calls: Arc::clone(&calls),
                },
            )?;
            Ok(())
        })
        .unwrap(),
    );

    let arp_req = make_sent(
        &registry,
        arp_frame(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 20),
            1,
        ),
    );
    let arp_resp = decode_packet(
        &registry,
        arp_frame(
            Ipv4Addr::new(192, 0, 2, 20),
            Ipv4Addr::new(192, 0, 2, 10),
            2,
        ),
        LinkType::ETHERNET,
    );

    let dissector = decode::Dissector::new(Arc::clone(&registry));
    let window = Window::open(&crate::clock::SystemClock, Duration::from_secs(10), None).unwrap();
    let collection = Collection::default();
    let sent = vec![arp_req];
    let mut accumulator = Accumulator::new(sent.len());

    let outcome = accumulator
        .process(
            Captured::new(arp_resp.frame, Some(Instant::now())),
            ProcessContext {
                registry: &registry,
                dissector: &dissector,
                request_count: sent.len(),
                sent: &sent,
                window: &window,
                collection: &collection,
            },
            None,
        )
        .unwrap();

    assert_eq!(outcome, ProcessOutcome::Continue);
    assert_eq!(accumulator.response_counts, vec![1]);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn custom_ip_matcher_goes_to_fallback_and_matches_identically() {
    let calls = Arc::new(AtomicUsize::new(0));
    let registry = Arc::new(
        builtin::registry_with(|builder| {
            builder.register_matcher(
                "ethernet",
                CountingTcpMatcher {
                    calls: Arc::clone(&calls),
                },
            )?;
            Ok(())
        })
        .unwrap(),
    );

    let wrap_eth = |mut packet: Packet| {
        packet
            .insert(
                0,
                Ethernet {
                    source: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                    destination: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
                    ..Default::default()
                },
            )
            .unwrap();
        packet
    };
    let sent = vec![
        make_sent(&registry, wrap_eth(tcp_request(41_000, 80))),
        make_sent(&registry, wrap_eth(tcp_request(41_001, 80))),
    ];
    let reply = decode_packet(
        &registry,
        wrap_eth(tcp_reply(41_001, 80)),
        LinkType::ETHERNET,
    );
    let dissector = decode::Dissector::new(Arc::clone(&registry));
    let window = Window::open(&crate::clock::SystemClock, Duration::from_secs(10), None).unwrap();
    let collection = Collection::default();
    let mut accumulator = Accumulator::new(sent.len());

    accumulator
        .process(
            Captured::new(reply.frame, Some(Instant::now())),
            ProcessContext {
                registry: &registry,
                dissector: &dissector,
                request_count: sent.len(),
                sent: &sent,
                window: &window,
                collection: &collection,
            },
            None,
        )
        .unwrap();

    assert_eq!(accumulator.response_counts, vec![0, 1]);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn conservative_discovery_evaluates_all_sent_requests_on_none_response_identity() {
    let registry = builtin::registry();
    let mut index = CandidateIndex::default();
    for i in 0..8 {
        let built = build_packet(&registry, tcp_request(42_000 + i as u16, 443));
        index.push(&built.packet, &registry);
    }

    // Response with an outer IPv6 header and > MAX_IPV6_EXTENSIONS triggers None from identity::response.
    let mut deep = Packet::default();
    deep.push(Ipv6 {
        source: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        destination: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        next_header: WireValue::Exact(0),
        ..Default::default()
    });
    for _ in 0..=packetcraftr_core::protocol::identity::MAX_RESPONSE_IDENTITIES {
        deep.push(HopByHop {
            next_header: WireValue::Exact(0),
            ..Default::default()
        });
    }
    assert!(packetcraftr_core::protocol::identity::response(&deep).is_none());
    let candidates: Vec<usize> = index.lookup(&deep).iter().collect();
    assert_eq!(candidates, vec![0, 1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn equal_confidence_matches_produce_ambiguous_attribution_and_diagnostic() {
    let registry = builtin::registry();
    let sent = vec![
        make_sent(&registry, tcp_request(43_000, 443)),
        make_sent(&registry, tcp_request(43_000, 443)),
    ];
    let reply = decode_packet(&registry, tcp_reply(43_000, 443), LinkType::RAW);
    let dissector = decode::Dissector::new(Arc::clone(&registry));
    let window = Window::open(&crate::clock::SystemClock, Duration::from_secs(10), None).unwrap();
    let collection = Collection::default();
    let mut accumulator = Accumulator::new(sent.len());

    accumulator
        .process(
            Captured::new(reply.frame, Some(Instant::now())),
            ProcessContext {
                registry: &registry,
                dissector: &dissector,
                request_count: sent.len(),
                sent: &sent,
                window: &window,
                collection: &collection,
            },
            None,
        )
        .unwrap();

    assert_eq!(accumulator.response_counts, vec![0, 0]);
    let mut diagnostics = Vec::new();
    accumulator
        .diagnostics
        .publish_new(|d| -> Result<(), ()> {
            diagnostics.push(d);
            Ok(())
        })
        .unwrap();
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code == "exchange.ambiguous_attribution"),
        "expected exchange.ambiguous_attribution diagnostic, got {diagnostics:?}"
    );
}

#[test]
fn indexed_workflow_matcher_skips_non_matching_buckets_while_unindexed_stays_linear() {
    let registry = builtin::registry();
    let count = 64;
    let sent: Vec<_> = (0..count)
        .map(|i| make_sent(&registry, tcp_request(44_000 + i as u16, 443)))
        .collect();
    let matching = decode_packet(&registry, tcp_reply(44_032, 443), LinkType::RAW);
    let unrelated = decode_packet(&registry, tcp_reply(59_999, 80), LinkType::RAW);
    let dissector = decode::Dissector::new(Arc::clone(&registry));
    let window = Window::open(&crate::clock::SystemClock, Duration::from_secs(10), None).unwrap();
    let collection = Collection::default();

    for indexed in [false, true] {
        let mut accumulator = Accumulator::new(count);
        accumulator.authoritative_matcher = true;
        accumulator.indexed_workflow_matcher = indexed;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let mut matcher = |_: usize, req: &Packet, resp: &decode::DecodedPacket| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            let Some(req_tcp) = req.get::<Tcp>() else {
                return false;
            };
            let Some(resp_tcp) = resp.packet.get::<Tcp>() else {
                return false;
            };
            req_tcp.source_port == resp_tcp.destination_port
                && req_tcp.destination_port == resp_tcp.source_port
        };

        accumulator
            .process(
                Captured::new(unrelated.frame.clone(), Some(Instant::now())),
                ProcessContext {
                    registry: &registry,
                    dissector: &dissector,
                    request_count: count,
                    sent: &sent,
                    window: &window,
                    collection: &collection,
                },
                Some(&mut matcher),
            )
            .unwrap();
        let unrelated_calls = calls.swap(0, Ordering::SeqCst);
        if indexed {
            assert_eq!(unrelated_calls, 0);
        } else {
            assert_eq!(unrelated_calls, count);
        }

        accumulator
            .process(
                Captured::new(matching.frame.clone(), Some(Instant::now())),
                ProcessContext {
                    registry: &registry,
                    dissector: &dissector,
                    request_count: count,
                    sent: &sent,
                    window: &window,
                    collection: &collection,
                },
                Some(&mut matcher),
            )
            .unwrap();
        let matching_calls = calls.load(Ordering::SeqCst);
        assert_eq!(accumulator.response_counts[32], 1);
        if indexed {
            assert_eq!(matching_calls, 1);
        } else {
            assert_eq!(matching_calls, count);
        }
    }
}

#[test]
fn indexed_workflow_promotion_skips_non_matching_buckets() {
    let registry = builtin::registry();
    let count = 64;
    let sent: Vec<_> = (0..count)
        .map(|i| make_sent(&registry, udp_request(45_000 + i as u16, 33_434)))
        .collect();
    let quoted = icmp_time_exceeded(&registry, &sent[27].built().packet);
    let unrelated = decode_packet(&registry, tcp_reply(59_998, 80), LinkType::RAW);
    let dissector = decode::Dissector::new(Arc::clone(&registry));
    let window = Window::open(&crate::clock::SystemClock, Duration::from_secs(10), None).unwrap();
    let collection = Collection::default();

    let mut accumulator = Accumulator::new(count);
    accumulator.indexed_workflow_matcher = true;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let mut matcher = |_: usize, req: &Packet, resp: &decode::DecodedPacket| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        let Some(req_udp) = req.get::<Udp>() else {
            return false;
        };
        resp.packet
            .get::<Icmpv4>()
            .is_some_and(|icmp| icmp.icmp_type == 11 && icmp.body.len() >= 28)
            && packetcraftr_core::protocol::identity::response(&resp.packet)
                .into_iter()
                .flatten()
                .any(|id| {
                    matches!(
                        id,
                        packetcraftr_core::protocol::identity::Identity::Transport {
                            source_port,
                            destination_port,
                            ..
                        } if source_port == req_udp.source_port
                            && destination_port == req_udp.destination_port
                    )
                })
    };

    let ctx = ProcessContext {
        registry: &registry,
        dissector: &dissector,
        request_count: count,
        sent: &sent,
        window: &window,
        collection: &collection,
    };

    // Process unrelated frame (stays unsolicited, 0 promotion matcher calls).
    accumulator
        .process(
            Captured::new(unrelated.frame, Some(Instant::now())),
            ctx,
            Some(&mut matcher),
        )
        .unwrap();
    accumulator.promote_workflow_unsolicited(ctx, &mut matcher);
    assert_eq!(calls.swap(0, Ordering::SeqCst), 0);

    // Process quoted ICMP error (unmatched by built-in UDP matcher if ICMP error, or promoted).
    // Even if built-in matcher didn't match, promotion checks only the single matching bucket.
    accumulator
        .process(
            Captured::new(quoted.frame, Some(Instant::now())),
            ctx,
            Some(&mut matcher),
        )
        .unwrap();
    accumulator.promote_workflow_unsolicited(ctx, &mut matcher);
    assert_eq!(accumulator.response_counts[27], 1);
    assert!(calls.load(Ordering::SeqCst) <= 1);
}

#[derive(Clone)]
struct ExpiringClock {
    expired: Arc<AtomicBool>,
}

impl Clock for ExpiringClock {
    type Error = std::convert::Infallible;

    fn now(&self) -> Instant {
        if self.expired.load(Ordering::SeqCst) {
            Instant::now() + Duration::from_secs(60)
        } else {
            Instant::now()
        }
    }

    fn wall_now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn sleep(
        &self,
        _delay: Duration,
        _deadline: &packetcraftr_core::budget::Deadline,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn indexed_authoritative_preserves_out_of_order_freshness_and_mid_loop_deadline() {
    let registry = builtin::registry();
    let req = tcp_request(46_000, 443);
    let built = build_packet(&registry, req);
    let older = packetcraftr_netio::transmit::Submission::start()
        .complete(built.bytes.len(), built.bytes.clone());
    std::thread::sleep(Duration::from_millis(1));
    let newer = packetcraftr_netio::transmit::Submission::start()
        .complete(built.bytes.len(), built.bytes.clone());
    let received_at = newer.timing().freshness_marker().monotonic() - Duration::from_nanos(1);
    assert!(received_at >= older.timing().freshness_marker().monotonic());

    let route = materialized_route(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
    );
    let sent = vec![
        Arc::new(SentPacket::try_new(built.clone(), route.clone(), newer).unwrap()),
        Arc::new(SentPacket::try_new(built, route, older).unwrap()),
    ];
    let reply = decode_packet(&registry, tcp_reply(46_000, 443), LinkType::RAW);
    let dissector = decode::Dissector::new(Arc::clone(&registry));
    let window = Window::open(&crate::clock::SystemClock, Duration::from_secs(10), None).unwrap();
    let collection = Collection::default();

    let mut accumulator = Accumulator::new(2);
    accumulator.authoritative_matcher = true;
    accumulator.indexed_workflow_matcher = true;
    let mut matcher = |_: usize, _: &Packet, _: &decode::DecodedPacket| true;
    let outcome = accumulator
        .process(
            Captured::new(reply.frame.clone(), Some(received_at)),
            ProcessContext {
                registry: &registry,
                dissector: &dissector,
                request_count: 2,
                sent: &sent,
                window: &window,
                collection: &collection,
            },
            Some(&mut matcher),
        )
        .unwrap();
    assert_eq!(outcome, ProcessOutcome::Continue);
    assert_eq!(accumulator.response_counts, vec![0, 1]);

    // Mid-loop deadline expiration while iterating a 2-entry colliding bucket.
    let clock = ExpiringClock {
        expired: Arc::new(AtomicBool::new(false)),
    };
    let expiring_window = Window::open(&clock, Duration::from_secs(10), None).unwrap();
    let mut accumulator = Accumulator::new(2);
    accumulator.authoritative_matcher = true;
    accumulator.indexed_workflow_matcher = true;
    let mut calls = 0;
    let expired = Arc::clone(&clock.expired);
    let mut expiring_matcher = |_: usize, _: &Packet, _: &decode::DecodedPacket| {
        calls += 1;
        expired.store(true, Ordering::SeqCst);
        true
    };
    let outcome = accumulator
        .process(
            Captured::new(reply.frame, Some(Instant::now())),
            ProcessContext {
                registry: &registry,
                dissector: &dissector,
                request_count: 2,
                sent: &sent,
                window: &expiring_window,
                collection: &collection,
            },
            Some(&mut expiring_matcher),
        )
        .unwrap();
    assert_eq!(outcome, ProcessOutcome::CorrelationDeadlineExpired);
    assert_eq!(calls, 1);
    assert_eq!(accumulator.response_counts, vec![0, 0]);
}

#[test]
fn large_batch_index_cuts_candidate_checks_by_over_95_percent() {
    let registry = builtin::registry();
    let sent_count = 10_000usize;
    let frame_count = 4_096usize;

    let sent: Vec<Arc<SentPacket>> = (0..sent_count)
        .map(|i| make_sent(&registry, tcp_request(10_000 + i as u16, 443)))
        .collect();
    let frames: Vec<decode::DecodedPacket> = (0..frame_count)
        .map(|i| {
            let packet = if i % 4 == 0 {
                tcp_reply(10_000 + i as u16, 443)
            } else {
                tcp_reply(50_000 + i as u16, 80)
            };
            decode_packet(&registry, packet, LinkType::RAW)
        })
        .collect();

    let dissector = decode::Dissector::new(Arc::clone(&registry));
    let window = Window::open(&crate::clock::SystemClock, Duration::from_secs(30), None).unwrap();
    let collection = Collection {
        max_responses: frame_count,
        max_unmatched_frames: frame_count,
        capture: packetcraftr_netio::capture::Limits {
            max_frames: frame_count * 2,
            max_bytes: 64 * 1024 * 1024,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut accumulator = Accumulator::new(sent_count);
    let received_at = Instant::now();

    let indexed_start = Instant::now();
    for decoded in &frames {
        let outcome = accumulator
            .process(
                Captured::new(decoded.frame.clone(), Some(received_at)),
                ProcessContext {
                    registry: &registry,
                    dissector: &dissector,
                    request_count: sent_count,
                    sent: &sent,
                    window: &window,
                    collection: &collection,
                },
                None,
            )
            .unwrap();
        assert_eq!(outcome, ProcessOutcome::Continue);
    }
    let indexed_elapsed = indexed_start.elapsed();

    let mut indexed_checks = 0usize;
    for decoded in &frames {
        indexed_checks += accumulator.index.lookup(&decoded.packet).iter().count();
    }

    let linear_checks = sent_count * frame_count;
    assert_eq!(indexed_checks, frame_count / 4);
    assert_eq!(
        accumulator.response_counts.iter().sum::<usize>(),
        frame_count / 4
    );
    assert!(
        indexed_checks * 100 < linear_checks * 5,
        "expected >95% reduction in candidate checks: indexed={indexed_checks}, linear={linear_checks}"
    );
    eprintln!(
        "10k sent x 4096 frames: indexed_checks={indexed_checks} vs linear_checks={linear_checks} ({:.4}% of linear), indexed_total_elapsed={indexed_elapsed:?}",
        (indexed_checks as f64 / linear_checks as f64) * 100.0
    );
}

#[test]
#[ignore = "full 10,000 x 4,096 linear-vs-indexed microbenchmark; run with --release -- --ignored --nocapture"]
fn benchmark_10k_sent_4096_frames_linear_vs_indexed() {
    let registry = builtin::registry();
    let sent_count = 10_000usize;
    let frame_count = 4_096usize;

    let sent_packets: Vec<Packet> = (0..sent_count)
        .map(|i| build_packet(&registry, tcp_request(10_000 + i as u16, 443)).packet)
        .collect();
    let responses: Vec<Packet> = (0..frame_count)
        .map(|i| {
            let packet = if i % 4 == 0 {
                tcp_reply(10_000 + i as u16, 443)
            } else {
                tcp_reply(50_000 + i as u16, 80)
            };
            decode_packet(&registry, packet, LinkType::RAW).packet
        })
        .collect();

    let mut index = CandidateIndex::default();
    let index_build_start = Instant::now();
    for packet in &sent_packets {
        index.push(packet, &registry);
    }
    let index_build_elapsed = index_build_start.elapsed();

    let mut linear_matcher_calls = 0usize;
    let mut linear_matches = 0usize;
    let linear_start = Instant::now();
    for response in &responses {
        for request in &sent_packets {
            for layer in request.iter() {
                let Some(matcher) = registry.matcher(layer.protocol_id().as_str()) else {
                    continue;
                };
                linear_matcher_calls += 1;
                if matcher.matches(request, response).is_some() {
                    linear_matches += 1;
                }
            }
        }
    }
    let linear_elapsed = linear_start.elapsed();

    let mut indexed_matcher_calls = 0usize;
    let mut indexed_matches = 0usize;
    let indexed_start = Instant::now();
    for response in &responses {
        for request_index in index.lookup(response).iter() {
            let request = &sent_packets[request_index];
            for layer in request.iter() {
                let Some(matcher) = registry.matcher(layer.protocol_id().as_str()) else {
                    continue;
                };
                indexed_matcher_calls += 1;
                if matcher.matches(request, response).is_some() {
                    indexed_matches += 1;
                }
            }
        }
    }
    let indexed_elapsed = indexed_start.elapsed();
    let indexed_total = index_build_elapsed + indexed_elapsed;

    assert_eq!(indexed_matches, linear_matches);
    let call_reduction =
        (1.0 - (indexed_matcher_calls as f64 / linear_matcher_calls as f64)) * 100.0;
    let time_reduction =
        (1.0 - (indexed_total.as_secs_f64() / linear_elapsed.as_secs_f64())) * 100.0;
    eprintln!(
        "10,000 sent x 4,096 frames:\n  linear:  {linear_elapsed:?}, {linear_matcher_calls} matcher calls\n  indexed: {indexed_total:?} (build {index_build_elapsed:?} + lookup/match {indexed_elapsed:?}), {indexed_matcher_calls} matcher calls\n  reduction: {time_reduction:.2}% runtime, {call_reduction:.4}% matcher calls"
    );
    assert!(
        call_reduction > 95.0,
        "expected >95% matcher call reduction, got {call_reduction:.2}%"
    );
    assert!(
        time_reduction > 95.0,
        "expected >95% runtime reduction, got {time_reduction:.2}%"
    );
}
