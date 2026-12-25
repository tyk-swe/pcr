// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use super::*;
use crate::scan::adaptive::Adaptive;
use crate::target::SelectedAddress;

fn adaptive_scheduler(host_timeout: Duration) -> Scheduler {
    let config = Adaptive {
        min_timeout: Duration::from_millis(1),
        max_timeout: Duration::from_secs(1),
        min_window: 1,
        initial_window: 1,
        host_timeout,
        retry_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(1),
    };
    Scheduler::Adaptive(Box::new(AdaptiveScheduler {
        controller: Controller::new(config, Duration::from_millis(1), 1),
        reservation: 0,
        admissions: [AdaptiveAdmission::new(0), AdaptiveAdmission::new(0)],
    }))
}

fn target() -> SelectedAddress {
    SelectedAddress::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
}

#[test]
fn host_expiry_during_neighbor_discovery_marks_it_incomplete() {
    let now = Instant::now();
    let target = target();
    let mut scheduler = adaptive_scheduler(Duration::from_secs(1));
    let host = scheduler.host_index(&target);
    scheduler.host_started(host, now);
    assert!(!scheduler.host_expired(host, now));
    assert!(scheduler.host_expired(host, now + Duration::from_secs(1)));
    let scheduling = scheduler.finish(0);
    assert_eq!(scheduling.incomplete.len(), 1);
    assert_eq!(scheduling.incomplete[0].address, target.address);
}

#[test]
fn adaptive_scheduler_reports_the_started_hosts_remaining_time() {
    let now = Instant::now();
    let target = target();
    let mut scheduler = adaptive_scheduler(Duration::from_secs(1));
    let host = scheduler.host_index(&target);
    scheduler.host_started(host, now);
    assert_eq!(
        scheduler.host_remaining(host, now),
        Some(Duration::from_secs(1))
    );
    assert_eq!(
        scheduler.host_remaining(host, now + Duration::from_millis(400)),
        Some(Duration::from_millis(600))
    );
    assert_eq!(
        scheduler.host_remaining(host, now + Duration::from_secs(2)),
        Some(Duration::ZERO)
    );
}

#[test]
fn fixed_scheduler_has_no_host_deadline() {
    let now = Instant::now();
    let mut scheduler = Scheduler::Fixed { peak: 0 };
    let host = scheduler.host_index(&target());
    assert_eq!(host, None);
    scheduler.host_started(host, now);
    assert!(!scheduler.host_expired(host, now));
    assert_eq!(scheduler.host_remaining(host, now), None);
}

use packetcraftr_core::packet::MacAddress;

#[derive(Default)]
struct MockLanState {
    armed_captures: usize,
    arp_requests: Vec<Ipv4Addr>,
    ipv4_probes: Vec<(MacAddress, Ipv4Addr)>,
    replies: HashMap<Ipv4Addr, (MacAddress, std::time::SystemTime)>,
    queued: std::collections::VecDeque<packetcraftr_netio::capture::Captured>,
    received_frames_per_session: u64,
}

#[derive(Clone)]
struct MockLanProviders {
    interface: packetcraftr_netio::interface::Id,
    source_ip: Ipv4Addr,
    source_mac: MacAddress,
    gateway: Option<Ipv4Addr>,
    state: Arc<std::sync::Mutex<MockLanState>>,
}

impl MockLanProviders {
    fn build_arp_reply(
        &self,
        target_ip: Ipv4Addr,
        responder_mac: MacAddress,
        timestamp: std::time::SystemTime,
    ) -> packetcraftr_core::frame::Frame {
        use packetcraftr_core::build::{Builder, Options as BuildOptions};
        use packetcraftr_core::codec::Addresses;
        use packetcraftr_core::field::WireValue;
        use packetcraftr_core::frame::{Frame, LinkType};
        use packetcraftr_core::packet::Packet;
        use packetcraftr_core::protocol::builtin;
        use packetcraftr_core::protocol::link::{Arp, Ethernet};

        let mut packet = Packet::with_capacity(2);
        packet.push(Ethernet {
            source: responder_mac.0,
            destination: self.source_mac.0,
            ether_type: WireValue::Exact(0x0806),
        });
        packet.push(Arp {
            hardware_type: 1,
            protocol_type: 0x0800,
            hardware_len: WireValue::Exact(6),
            protocol_len: WireValue::Exact(4),
            operation: Arp::OPERATION_REPLY,
            sender_hardware: responder_mac.0,
            sender_protocol: target_ip,
            target_hardware: self.source_mac.0,
            target_protocol: self.source_ip,
        });
        let built = Builder::new(builtin::registry())
            .build(packet, Addresses::default(), BuildOptions::default())
            .unwrap();
        let mut frame = Frame::new(Some(timestamp), LinkType::ETHERNET, built.bytes).unwrap();
        frame.interface = Some(self.interface.index);
        frame
    }
}

impl packetcraftr_netio::interface::Provider for MockLanProviders {
    fn interfaces(
        &self,
        _: &Deadline,
    ) -> Result<Vec<packetcraftr_netio::interface::Info>, packetcraftr_netio::interface::Error>
    {
        Ok(vec![packetcraftr_netio::interface::Info {
            id: self.interface.clone(),
            description: None,
            mac_address: Some(self.source_mac),
            addresses: Vec::new(),
            flags: Default::default(),
            mtu: Some(1500),
            capability: packetcraftr_netio::link::Capability::Layer2,
            link_type: packetcraftr_core::frame::LinkType::ETHERNET,
        }])
    }
}

impl packetcraftr_netio::route::Provider for MockLanProviders {
    type Error = std::convert::Infallible;

    fn lookup_with_preferences(
        &self,
        _destination: IpAddr,
        _: Option<&packetcraftr_netio::interface::Id>,
        _: Option<IpAddr>,
        _: &Deadline,
    ) -> Result<packetcraftr_netio::route::Decision, Self::Error> {
        use packetcraftr_netio::link::Capability;
        use packetcraftr_netio::route::{Decision, Scope, SelectionReason};
        Ok(Decision {
            interface: self.interface.clone(),
            source_mac: Some(self.source_mac),
            selected_source: Some(IpAddr::V4(self.source_ip)),
            preferred_source: None,
            next_hop: self.gateway.map(IpAddr::V4),
            selection_reason: if self.gateway.is_some() {
                SelectionReason::Gateway
            } else {
                SelectionReason::OnLink
            },
            destination_scope: Scope::Private,
            mtu: 1500,
            capability: Capability::Layer2,
            link_type: packetcraftr_core::frame::LinkType::ETHERNET,
        })
    }
}

impl packetcraftr_netio::transmit::Provider for MockLanProviders {
    fn send(
        &self,
        outbound: packetcraftr_netio::transmit::Outbound<'_>,
    ) -> Result<packetcraftr_netio::transmit::Report, packetcraftr_netio::Error> {
        let bytes = outbound.bytes().clone();
        let report =
            packetcraftr_netio::transmit::Submission::start().complete(bytes.len(), bytes.clone());
        let sent_at = report.timing().freshness_marker().monotonic();
        let mut state = self.state.lock().unwrap();
        if bytes.len() >= 42 && bytes[12..14] == [0x08, 0x06] {
            let target_ip = Ipv4Addr::new(bytes[38], bytes[39], bytes[40], bytes[41]);
            state.arp_requests.push(target_ip);
            if let Some(&(mac, observed_at)) = state.replies.get(&target_ip) {
                let frame = self.build_arp_reply(target_ip, mac, observed_at);
                state
                    .queued
                    .push_back(packetcraftr_netio::capture::Captured::new(
                        frame,
                        Some(sent_at),
                    ));
                state.received_frames_per_session += 1;
            }
        } else if bytes.len() >= 34 && bytes[12..14] == [0x08, 0x00] {
            let dst_mac = MacAddress([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]);
            let dst_ip = Ipv4Addr::new(bytes[30], bytes[31], bytes[32], bytes[33]);
            state.ipv4_probes.push((dst_mac, dst_ip));
        }
        Ok(report)
    }
}

struct MockLanSession {
    metadata: packetcraftr_netio::capture::Metadata,
    state: Arc<std::sync::Mutex<MockLanState>>,
    received_at_start: u64,
}

impl packetcraftr_netio::capture::Session for MockLanSession {
    fn metadata(&self) -> &packetcraftr_netio::capture::Metadata {
        &self.metadata
    }

    fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }

    fn next_captured_frame(
        &mut self,
        _: &Deadline,
    ) -> Result<Option<packetcraftr_netio::capture::Captured>, packetcraftr_netio::Error> {
        Ok(self.state.lock().unwrap().queued.pop_front())
    }

    fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }

    fn stats(&self) -> packetcraftr_netio::capture::Stats {
        let total = self.state.lock().unwrap().received_frames_per_session;
        packetcraftr_netio::capture::Stats {
            received_frames: total.saturating_sub(self.received_at_start),
            ..packetcraftr_netio::capture::Stats::default()
        }
    }
}

impl packetcraftr_netio::capture::Provider for MockLanProviders {
    type Capture = MockLanSession;

    fn arm_capture(
        &self,
        request: &packetcraftr_netio::capture::Request,
        _: &Deadline,
    ) -> Result<Self::Capture, packetcraftr_netio::Error> {
        let mut state = self.state.lock().unwrap();
        state.armed_captures += 1;
        let received_at_start = state.received_frames_per_session;
        Ok(MockLanSession {
            metadata: packetcraftr_netio::capture::Metadata {
                interface: request.interface.clone(),
                link_type: packetcraftr_core::frame::LinkType::ETHERNET,
                snap_length: request.settings.limits.snap_length,
                native: Default::default(),
            },
            state: Arc::clone(&self.state),
            received_at_start,
        })
    }
}

fn allow_destinations(addresses: &[&str]) -> crate::policy::Policy {
    use crate::policy::{DestinationConstraint, Policy};
    Policy {
        allowed_destinations: addresses
            .iter()
            .map(|address| DestinationConstraint::Exact(address.parse().unwrap()))
            .collect(),
        ..Policy::default()
    }
}

fn selection_of(addresses: &[&str]) -> crate::target::Selection {
    crate::target::Selection {
        include: addresses
            .iter()
            .map(|address| address.parse().unwrap())
            .collect(),
        exclude: Vec::new(),
    }
}

#[test]
fn routed_scan_deduplicates_shared_gateway_next_hop_requests() {
    use crate::probe::Endpoint;
    use crate::scan::{Collector, Limits, TcpScan, discovery};
    use crate::target::Family;
    use packetcraftr_core::protocol::builtin;

    let gateway = Ipv4Addr::new(192, 0, 2, 254);
    let gateway_mac = MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0xfe]);
    let observed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_100);
    let state = Arc::new(std::sync::Mutex::new(MockLanState::default()));
    state
        .lock()
        .unwrap()
        .replies
        .insert(gateway, (gateway_mac, observed));

    let providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: Some(gateway),
        state: Arc::clone(&state),
    };
    let targets = [
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
    ];
    let allowed = [
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
        "192.0.2.254",
    ];
    let client = Client::new(
        builtin::registry(),
        allow_destinations(&allowed),
        crate::ProviderSet::packet(
            providers.clone(),
            providers.clone(),
            providers.clone(),
            providers,
        )
        .with_resolver(crate::target::SystemResolver),
    );
    let request = Request {
        max_in_flight: 16,
        targets: selection_of(&targets),
        target_sources: Vec::new(),
        endpoints: vec![Endpoint::Tcp { port: 80 }],
        tcp_scan: TcpScan::default(),
        sctp_scan: crate::scan::SctpScan::default(),
        discovery: discovery::Options {
            mode: discovery::Mode::Skipped,
            neighbor: false,
            probes: Vec::new(),
            unresponsive: discovery::Unresponsive::Skip,
        },
        udp_payload: bytes::Bytes::new(),
        udp_profiles: Default::default(),
        address_family: Family::Any,
        attempts: 1,
        adaptive: None,
        timeout: Duration::from_millis(50),
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };

    let mut collector = Collector::default();
    let report = client.scan(request, &mut collector).unwrap();
    assert_eq!(report.hosts.len(), 4);

    let state = state.lock().unwrap();
    // All 4 targets share the same gateway, so only 1 ARP request is sent.
    assert_eq!(state.arp_requests, vec![gateway]);
    // Every target's scan probe was sent to the gateway's cached MAC address.
    assert_eq!(state.ipv4_probes.len(), 4);
    assert!(
        state
            .ipv4_probes
            .iter()
            .all(|(dst_mac, _)| *dst_mac == gateway_mac)
    );
}

#[test]
fn lan_neighbor_discovery_batches_capture_and_preserves_order_and_stats() {
    use crate::scan::{Collector, Limits, TcpScan, discovery};
    use crate::target::Family;
    use packetcraftr_core::protocol::builtin;

    let ip1 = Ipv4Addr::new(192, 0, 2, 10);
    let ip2 = Ipv4Addr::new(192, 0, 2, 11);
    let ip3 = Ipv4Addr::new(192, 0, 2, 12);
    let ip4 = Ipv4Addr::new(192, 0, 2, 13);
    let mac1 = MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);
    let mac3 = MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x12]);
    let obs1 = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_201);
    let obs3 = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_203);

    let state = Arc::new(std::sync::Mutex::new(MockLanState::default()));
    {
        let mut guard = state.lock().unwrap();
        guard.replies.insert(ip1, (mac1, obs1));
        guard.replies.insert(ip3, (mac3, obs3));
    }

    let providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: None,
        state: Arc::clone(&state),
    };
    let targets = ["192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"];
    let client = Client::new(
        builtin::registry(),
        allow_destinations(&targets),
        crate::ProviderSet::packet(
            providers.clone(),
            providers.clone(),
            providers.clone(),
            providers,
        )
        .with_resolver(crate::target::SystemResolver),
    );
    let request = Request {
        max_in_flight: 4,
        targets: selection_of(&targets),
        target_sources: Vec::new(),
        endpoints: Vec::new(),
        tcp_scan: TcpScan::default(),
        sctp_scan: crate::scan::SctpScan::default(),
        discovery: discovery::Options {
            mode: discovery::Mode::Only,
            neighbor: true,
            probes: Vec::new(),
            unresponsive: discovery::Unresponsive::Skip,
        },
        udp_payload: bytes::Bytes::new(),
        udp_profiles: Default::default(),
        address_family: Family::Any,
        attempts: 2,
        adaptive: None,
        timeout: Duration::from_millis(50),
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };

    let mut collector = Collector::default();
    let report = client.scan(request, &mut collector).unwrap();

    // Exactly 1 capture session was armed for the entire 4-target, 2-attempt discovery.
    assert_eq!(state.lock().unwrap().armed_captures, 1);

    // Host records preserve exact target selection order and observed_at timestamps.
    let addresses: Vec<IpAddr> = report.hosts.iter().map(|host| host.address).collect();
    assert_eq!(
        addresses,
        vec![
            IpAddr::V4(ip1),
            IpAddr::V4(ip2),
            IpAddr::V4(ip3),
            IpAddr::V4(ip4)
        ]
    );
    assert_eq!(report.hosts[0].state, discovery::State::Responded);
    assert_eq!(
        report.hosts[0].neighbor.as_ref().unwrap().observed_at,
        Some(obs1)
    );
    assert_eq!(report.hosts[0].neighbor.as_ref().unwrap().attempts, 1);
    assert_eq!(report.hosts[1].state, discovery::State::NoResponse);
    assert_eq!(
        report.hosts[1].neighbor.as_ref().unwrap().outcome,
        discovery::NeighborOutcome::Silent
    );
    assert_eq!(report.hosts[1].neighbor.as_ref().unwrap().attempts, 2);
    assert_eq!(report.hosts[2].state, discovery::State::Responded);
    assert_eq!(
        report.hosts[2].neighbor.as_ref().unwrap().observed_at,
        Some(obs3)
    );
    assert_eq!(report.hosts[2].neighbor.as_ref().unwrap().attempts, 1);
    assert_eq!(report.hosts[3].state, discovery::State::NoResponse);
    assert_eq!(report.hosts[3].neighbor.as_ref().unwrap().attempts, 2);

    // Shared capture statistics are counted once (2 replies received), not multiplied by 4 targets.
    assert_eq!(report.stats.capture.received_frames, 2);
    // 1 attempt each for ip1 & ip3, 2 attempts each for ip2 & ip4 = 6 total ARP requests.
    assert_eq!(report.stats.packets_attempted, 6);
}
