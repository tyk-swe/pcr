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
fn adaptive_scheduler_reports_the_hosts_budget() {
    let now = Instant::now();
    let target = target();
    let mut scheduler = adaptive_scheduler(Duration::from_secs(1));
    let host = scheduler.host_index(&target);
    assert_eq!(
        scheduler.host_budget(host),
        Some(crate::neighbor::HostBudget::start_on_send(
            Duration::from_secs(1)
        ))
    );
    scheduler.host_started(host, now);
    assert_eq!(
        scheduler.host_budget(host),
        Some(crate::neighbor::HostBudget::deadline(
            now + Duration::from_secs(1)
        ))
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
    assert_eq!(scheduler.host_budget(host), None);
}

use packetcraftr_core::packet::MacAddress;

#[derive(Default)]
struct MockLanState {
    armed_captures: usize,
    arp_requests: Vec<Ipv4Addr>,
    ipv4_probes: Vec<(MacAddress, Ipv4Addr)>,
    replies: HashMap<Ipv4Addr, (MacAddress, std::time::SystemTime)>,
    reply_delays: HashMap<Ipv4Addr, Duration>,
    unrelated_on_arp: Vec<packetcraftr_core::frame::Frame>,
    fail_arp_for: Option<Ipv4Addr>,
    fail_arp_for_source: Option<Ipv4Addr>,
    gateway_overrides: HashMap<Ipv4Addr, Ipv4Addr>,
    source_overrides: HashMap<Ipv4Addr, Ipv4Addr>,
    route_lookup_delays: HashMap<Ipv4Addr, Duration>,
    queued: std::collections::VecDeque<packetcraftr_netio::capture::Captured>,
    received_frames_per_session: u64,
    wait_out_idle_polls: bool,
}

#[derive(Clone)]
struct MockLanProviders {
    interface: packetcraftr_netio::interface::Id,
    source_ip: Ipv4Addr,
    source_mac: MacAddress,
    gateway: Option<Ipv4Addr>,
    second_interface: Option<(packetcraftr_netio::interface::Id, Ipv4Addr)>,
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
        let interface_index = match &self.second_interface {
            Some((id, address)) if *address == target_ip => id.index,
            _ => self.interface.index,
        };
        frame.interface = Some(interface_index);
        frame
    }
}

impl packetcraftr_netio::interface::Provider for MockLanProviders {
    fn interfaces(
        &self,
        _: &Deadline,
    ) -> Result<Vec<packetcraftr_netio::interface::Info>, packetcraftr_netio::interface::Error>
    {
        Ok(std::iter::once(&self.interface)
            .chain(self.second_interface.as_ref().map(|(id, _)| id))
            .map(|id| packetcraftr_netio::interface::Info {
                id: id.clone(),
                description: None,
                mac_address: Some(self.source_mac),
                addresses: Vec::new(),
                flags: Default::default(),
                mtu: Some(1500),
                capability: packetcraftr_netio::link::Capability::Layer2,
                link_type: packetcraftr_core::frame::LinkType::ETHERNET,
            })
            .collect())
    }
}

impl packetcraftr_netio::route::Provider for MockLanProviders {
    type Error = std::convert::Infallible;

    fn lookup_with_preferences(
        &self,
        destination: IpAddr,
        _: Option<&packetcraftr_netio::interface::Id>,
        _: Option<IpAddr>,
        _: &Deadline,
    ) -> Result<packetcraftr_netio::route::Decision, Self::Error> {
        use packetcraftr_netio::link::Capability;
        use packetcraftr_netio::route::{Decision, Scope, SelectionReason};
        let delay = match destination {
            IpAddr::V4(ipv4) => self.state.lock().unwrap().route_lookup_delays.remove(&ipv4),
            IpAddr::V6(_) => None,
        };
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        let interface = match &self.second_interface {
            Some((id, address)) if destination == IpAddr::V4(*address) => id.clone(),
            _ => self.interface.clone(),
        };
        let (gateway, selected_source) = match destination {
            IpAddr::V4(ipv4) => {
                let guard = self.state.lock().unwrap();
                (
                    guard.gateway_overrides.get(&ipv4).copied().or(self.gateway),
                    guard
                        .source_overrides
                        .get(&ipv4)
                        .copied()
                        .unwrap_or(self.source_ip),
                )
            }
            IpAddr::V6(_) => (self.gateway, self.source_ip),
        };
        Ok(Decision {
            interface,
            source_mac: Some(self.source_mac),
            selected_source: Some(IpAddr::V4(selected_source)),
            preferred_source: None,
            next_hop: gateway.map(IpAddr::V4),
            selection_reason: if gateway.is_some() {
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
            let sender_ip = Ipv4Addr::new(bytes[28], bytes[29], bytes[30], bytes[31]);
            let target_ip = Ipv4Addr::new(bytes[38], bytes[39], bytes[40], bytes[41]);
            if state.fail_arp_for == Some(target_ip) || state.fail_arp_for_source == Some(sender_ip)
            {
                return Err(packetcraftr_netio::Error::Send {
                    message: "simulated transmit failure".to_owned(),
                    source: None,
                });
            }
            state.arp_requests.push(target_ip);
            if let Some(&(mac, observed_at)) = state.replies.get(&target_ip) {
                let frame = self.build_arp_reply(target_ip, mac, observed_at);
                let received_at = state
                    .reply_delays
                    .get(&target_ip)
                    .copied()
                    .and_then(|delay| sent_at.checked_add(delay))
                    .unwrap_or(sent_at);
                state
                    .queued
                    .push_back(packetcraftr_netio::capture::Captured::new(
                        frame,
                        Some(received_at),
                    ));
                state.received_frames_per_session += 1;
            }
            for frame in std::mem::take(&mut state.unrelated_on_arp) {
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
        deadline: &Deadline,
    ) -> Result<Option<packetcraftr_netio::capture::Captured>, packetcraftr_netio::Error> {
        let mut state = self.state.lock().unwrap();
        let captured = state.queued.pop_front();
        if captured.is_none() && state.wait_out_idle_polls {
            drop(state);
            std::thread::sleep(deadline.limit());
        }
        Ok(captured)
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
        second_interface: None,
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
    assert_eq!(state.arp_requests, vec![gateway]);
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
        second_interface: None,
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

    assert_eq!(state.lock().unwrap().armed_captures, 1);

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

#[test]
fn adaptive_host_timeout_starts_when_its_interface_batch_does() {
    use crate::scan::{Collector, Limits, TcpScan, discovery};
    use crate::target::Family;
    use packetcraftr_core::protocol::builtin;

    let first = Ipv4Addr::new(192, 0, 2, 10);
    let second = Ipv4Addr::new(192, 0, 2, 20);
    let state = Arc::new(std::sync::Mutex::new(MockLanState {
        wait_out_idle_polls: true,
        ..MockLanState::default()
    }));
    let providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: None,
        second_interface: Some((
            packetcraftr_netio::interface::Id {
                index: 2,
                name: "eth1".to_owned(),
            },
            second,
        )),
        state: Arc::clone(&state),
    };
    let targets = ["192.0.2.10", "192.0.2.20"];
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
    let timeout = Duration::from_millis(60);
    let request = Request {
        max_in_flight: 1,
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
        attempts: 3,
        adaptive: Some(Adaptive {
            min_timeout: timeout,
            max_timeout: timeout,
            min_window: 1,
            initial_window: 1,
            host_timeout: timeout * 2,
            retry_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(1),
        }),
        timeout,
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };

    client.scan(request, &mut Collector::default()).unwrap();

    let state = state.lock().unwrap();
    assert_eq!(state.armed_captures, 2);
    assert!(state.arp_requests.contains(&first));
    assert!(
        state.arp_requests.contains(&second),
        "the second interface's host expired before its batch began: {:?}",
        state.arp_requests
    );
}

#[test]
fn adaptive_cached_host_on_later_interface_survives_earlier_batch() {
    use crate::probe::Endpoint;
    use crate::scan::{Collector, Limits, TcpScan, discovery};
    use crate::target::Family;
    use packetcraftr_core::protocol::builtin;

    let first_a = Ipv4Addr::new(192, 0, 2, 10);
    let first_b = Ipv4Addr::new(192, 0, 2, 11);
    let first_c = Ipv4Addr::new(192, 0, 2, 12);
    let first_d = Ipv4Addr::new(192, 0, 2, 13);
    let second = Ipv4Addr::new(192, 0, 2, 20);
    let second_mac = MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x20]);
    let observed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_400);
    let state = Arc::new(std::sync::Mutex::new(MockLanState::default()));
    state
        .lock()
        .unwrap()
        .replies
        .insert(second, (second_mac, observed));

    let providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: None,
        second_interface: Some((
            packetcraftr_netio::interface::Id {
                index: 2,
                name: "eth1".to_owned(),
            },
            second,
        )),
        state: Arc::clone(&state),
    };
    let targets = [
        "192.0.2.10",
        "192.0.2.11",
        "192.0.2.12",
        "192.0.2.13",
        "192.0.2.20",
    ];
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

    // Warm the neighbor cache for `second` on `eth1`.
    let warm = Request {
        max_in_flight: 1,
        targets: selection_of(&["192.0.2.20"]),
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
        attempts: 1,
        adaptive: None,
        timeout: Duration::from_millis(40),
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };
    client.scan(warm, &mut Collector::default()).unwrap();

    {
        let mut guard = state.lock().unwrap();
        guard.arp_requests.clear();
        guard.ipv4_probes.clear();
        guard.wait_out_idle_polls = true;
    }

    let timeout = Duration::from_millis(50);
    let adaptive = Adaptive {
        min_timeout: timeout,
        max_timeout: timeout,
        min_window: 1,
        initial_window: 1,
        host_timeout: Duration::from_millis(120),
        retry_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(1),
    };

    // Mixed cached/uncached neighbor discovery followed by TCP scan probes.
    let discovery_and_scan = Request {
        max_in_flight: 1,
        targets: selection_of(&["192.0.2.10", "192.0.2.20"]),
        target_sources: Vec::new(),
        endpoints: vec![Endpoint::Tcp { port: 80 }],
        tcp_scan: TcpScan::default(),
        sctp_scan: crate::scan::SctpScan::default(),
        discovery: discovery::Options {
            mode: discovery::Mode::Before,
            neighbor: true,
            probes: Vec::new(),
            unresponsive: discovery::Unresponsive::Skip,
        },
        udp_payload: bytes::Bytes::new(),
        udp_profiles: Default::default(),
        address_family: Family::Any,
        attempts: 3,
        adaptive: Some(adaptive),
        timeout,
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };
    let report = client
        .scan(discovery_and_scan, &mut Collector::default())
        .unwrap();
    {
        let guard = state.lock().unwrap();
        assert!(guard.arp_requests.contains(&first_a));
        assert!(
            !guard.arp_requests.contains(&second),
            "cached target should not have triggered a new ARP request"
        );
        assert!(
            guard.ipv4_probes.contains(&(second_mac, second)),
            "cached host on eth1 expired during eth0's neighbor discovery batch: {:?}",
            guard.ipv4_probes
        );
    }
    assert!(
        report
            .scheduling
            .incomplete
            .iter()
            .any(|host| host.address == IpAddr::V4(first_a))
    );

    // Mixed cached/uncached next-hop resolution during discovery probes.
    {
        let mut guard = state.lock().unwrap();
        guard.arp_requests.clear();
        guard.ipv4_probes.clear();
    }
    let next_hop_scan = Request {
        max_in_flight: 1,
        targets: selection_of(&targets),
        target_sources: Vec::new(),
        endpoints: Vec::new(),
        tcp_scan: TcpScan::default(),
        sctp_scan: crate::scan::SctpScan::default(),
        discovery: discovery::Options {
            mode: discovery::Mode::Only,
            neighbor: false,
            probes: vec![Endpoint::Tcp { port: 80 }],
            unresponsive: discovery::Unresponsive::Skip,
        },
        udp_payload: bytes::Bytes::new(),
        udp_profiles: Default::default(),
        address_family: Family::Any,
        attempts: 1,
        adaptive: Some(adaptive),
        timeout,
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };
    let report = client
        .scan(next_hop_scan, &mut Collector::default())
        .unwrap();
    {
        let guard = state.lock().unwrap();
        assert!(guard.arp_requests.contains(&first_a));
        assert!(guard.arp_requests.contains(&first_b));
        assert!(guard.arp_requests.contains(&first_c));
        assert!(guard.arp_requests.contains(&first_d));
        assert!(
            !guard.arp_requests.contains(&second),
            "cached target should not have triggered a new next-hop ARP request"
        );
        assert!(
            guard.ipv4_probes.contains(&(second_mac, second)),
            "cached host on eth1 expired during eth0's next-hop batch: {:?}",
            guard.ipv4_probes
        );
    }
    assert!(
        report
            .hosts
            .iter()
            .find(|host| host.address == IpAddr::V4(second))
            .is_some_and(|host| !host.probes.is_empty()),
        "cached host on eth1 should have its discovery probe executed: {:?}",
        report.hosts
    );
}

#[test]
fn silent_next_hop_batch_preserves_failure_evidence_and_capture_stats() {
    use crate::scan::executor::{ClientExecutor, NeighborTarget, NextHopBatchOutcome};
    use crate::scan::{Limits, TcpScan, discovery};
    use crate::target::Family;
    use packetcraftr_core::frame::{Frame, LinkType};
    use packetcraftr_core::protocol::builtin;

    let gateway1 = Ipv4Addr::new(192, 0, 2, 254);
    let gateway2 = Ipv4Addr::new(192, 0, 2, 253);
    let target1 = Ipv4Addr::new(198, 51, 100, 10);
    let target2 = Ipv4Addr::new(198, 51, 100, 11);
    let unrelated = Frame::new(
        None,
        LinkType::ETHERNET,
        bytes::Bytes::from_static(&[0xaa; 14]),
    )
    .unwrap();
    let state = Arc::new(std::sync::Mutex::new(MockLanState::default()));
    {
        let mut guard = state.lock().unwrap();
        guard.unrelated_on_arp.push(unrelated.clone());
        guard.gateway_overrides.insert(target1, gateway1);
        guard.gateway_overrides.insert(target2, gateway2);
    }

    let providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: None,
        second_interface: None,
        state: Arc::clone(&state),
    };
    let targets = ["198.51.100.10", "198.51.100.11"];
    let client = Client::new(
        builtin::registry(),
        allow_destinations(&[
            "198.51.100.10",
            "198.51.100.11",
            "192.0.2.254",
            "192.0.2.253",
        ]),
        crate::ProviderSet::packet(
            providers.clone(),
            providers.clone(),
            providers.clone(),
            providers,
        )
        .with_resolver(crate::target::SystemResolver),
    );
    let request = Request {
        max_in_flight: 2,
        targets: selection_of(&targets),
        target_sources: Vec::new(),
        endpoints: Vec::new(),
        tcp_scan: TcpScan::default(),
        sctp_scan: crate::scan::SctpScan::default(),
        discovery: discovery::Options::default(),
        udp_payload: bytes::Bytes::new(),
        udp_profiles: Default::default(),
        address_family: Family::Any,
        attempts: 1,
        adaptive: None,
        timeout: Duration::from_millis(20),
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };
    let operation = crate::engine::operation::Operation::new(&client, Duration::from_secs(1));
    let mut executor = ClientExecutor::new(&client, &request, &operation);
    let selected1 = SelectedAddress::new(IpAddr::V4(target1));
    let selected2 = SelectedAddress::new(IpAddr::V4(target2));
    let deadline = Deadline::new(Duration::from_secs(1));
    let prepared = executor
        .prepare_next_hops(
            &[
                NeighborTarget {
                    index: 0,
                    target: &selected1,
                    host_budget: None,
                },
                NeighborTarget {
                    index: 1,
                    target: &selected2,
                    host_budget: None,
                },
            ],
            &deadline,
        )
        .unwrap();
    assert_eq!(prepared.batches.len(), 1);

    let batch = prepared.batches.into_iter().next().unwrap();
    let mut executed = executor
        .execute_next_hop_batch(batch, 2, None, &deadline)
        .unwrap();
    assert_eq!(executed.outcomes.len(), 2);
    assert_eq!(executed.captured.len(), 1);
    assert_eq!(executed.captured[0].bytes(), unrelated.bytes());
    assert!(!executed.evidence_truncated);
    assert_eq!(executed.stats.capture.received_frames, 1);

    let mut outcomes = std::mem::take(&mut executed.outcomes).into_iter();
    let first = outcomes.next().unwrap().outcome;
    let second = outcomes.next().unwrap().outcome;
    let NextHopBatchOutcome::Silent(first_silent) = first else {
        panic!("expected first silent next-hop outcome");
    };
    let NextHopBatchOutcome::Silent(second_silent) = second else {
        panic!("expected second silent next-hop outcome");
    };

    let first_error = executed.take_silent_error(first_silent);
    match &first_error {
        crate::neighbor::Error::NotFound {
            target,
            captured,
            evidence_truncated,
            capture_statistics,
            ..
        } => {
            assert_eq!(*target, IpAddr::V4(gateway1));
            assert_eq!(captured.len(), 1);
            assert_eq!(captured[0].bytes(), unrelated.bytes());
            assert!(!evidence_truncated);
            assert_eq!(capture_statistics.received_frames, 1);
            let exchange_stats = first_error.exchange_stats(Duration::ZERO).unwrap();
            assert_eq!(exchange_stats.capture.received_frames, 1);
        }
        other => panic!("expected NotFound error, got {other:?}"),
    }
    assert!(executed.captured.is_empty());

    let second_error = executed.take_silent_error(second_silent);
    match &second_error {
        crate::neighbor::Error::NotFound {
            target,
            captured,
            capture_statistics,
            ..
        } => {
            assert_eq!(*target, IpAddr::V4(gateway2));
            assert!(captured.is_empty());
            assert_eq!(capture_statistics.received_frames, 1);
        }
        other => panic!("expected NotFound error, got {other:?}"),
    }
}

#[test]
fn shared_next_hop_marks_every_target_as_requested() {
    use crate::scan::executor::{ClientExecutor, NeighborTarget, NextHopBatchOutcome};
    use crate::scan::{Limits, TcpScan, discovery};
    use crate::target::Family;
    use packetcraftr_core::protocol::builtin;

    let gateway1 = Ipv4Addr::new(192, 0, 2, 254);
    let gateway2 = Ipv4Addr::new(192, 0, 2, 253);
    let gateway1_mac = MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0xfe]);
    let observed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_200);
    let t1 = Ipv4Addr::new(198, 51, 100, 1);
    let t2 = Ipv4Addr::new(198, 51, 100, 2);
    let state = Arc::new(std::sync::Mutex::new(MockLanState::default()));
    state
        .lock()
        .unwrap()
        .replies
        .insert(gateway1, (gateway1_mac, observed));

    let providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: Some(gateway1),
        second_interface: None,
        state: Arc::clone(&state),
    };
    let targets = ["198.51.100.1", "198.51.100.2"];
    let client = Client::new(
        builtin::registry(),
        allow_destinations(&["198.51.100.1", "198.51.100.2", "192.0.2.254", "192.0.2.253"]),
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
        discovery: discovery::Options::default(),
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
    let operation = crate::engine::operation::Operation::new(&client, Duration::from_secs(1));
    let mut executor = ClientExecutor::new(&client, &request, &operation);
    let selected1 = SelectedAddress::new(IpAddr::V4(t1));
    let selected2 = SelectedAddress::new(IpAddr::V4(t2));
    let deadline = Deadline::new(Duration::from_secs(1));

    let prepared = executor
        .prepare_next_hops(
            &[
                NeighborTarget {
                    index: 0,
                    target: &selected1,
                    host_budget: None,
                },
                NeighborTarget {
                    index: 1,
                    target: &selected2,
                    host_budget: None,
                },
            ],
            &deadline,
        )
        .unwrap();
    assert_eq!(prepared.batches.len(), 1);
    let batch = prepared.batches.into_iter().next().unwrap();
    let executed = executor
        .execute_next_hop_batch(batch, 4, None, &deadline)
        .unwrap();
    assert_eq!(executed.outcomes.len(), 2);
    assert!(
        executed
            .outcomes
            .iter()
            .all(|item| matches!(item.outcome, NextHopBatchOutcome::Resolved))
    );
    assert_eq!(state.lock().unwrap().arp_requests, vec![gateway1]);

    // Reroute the second member to a different uncached gateway.
    state.lock().unwrap().gateway_overrides.insert(t2, gateway2);
    let (failed_address, error) = executor
        .prepare_next_hops(
            &[NeighborTarget {
                index: 1,
                target: &selected2,
                host_budget: None,
            }],
            &deadline,
        )
        .err()
        .expect("second member must reject a second uncached next-hop resolution");
    assert_eq!(failed_address, IpAddr::V4(t2));
    assert!(
        error.to_string().contains(&gateway2.to_string()),
        "expected UnresolvedNeighbor for {gateway2}, got {error}"
    );
    assert_eq!(state.lock().unwrap().arp_requests, vec![gateway1]);
}

#[test]
fn next_hop_batch_checks_host_deadline_at_entry_resolution_time() {
    use crate::scan::executor::{ClientExecutor, NeighborTarget, NextHopBatchOutcome};
    use crate::scan::{Limits, TcpScan, discovery};
    use crate::target::Family;
    use packetcraftr_core::protocol::builtin;

    let fast_gw = Ipv4Addr::new(192, 0, 2, 251);
    let silent_gw = Ipv4Addr::new(192, 0, 2, 252);
    let shared_gw = Ipv4Addr::new(192, 0, 2, 253);
    let fast_mac = MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0xfb]);
    let shared_mac = MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0xfd]);
    let observed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_300);

    let fast_target = Ipv4Addr::new(198, 51, 100, 1);
    let silent_target = Ipv4Addr::new(198, 51, 100, 2);
    let shared_expired_target = Ipv4Addr::new(198, 51, 100, 3);
    let shared_timely_target = Ipv4Addr::new(198, 51, 100, 4);

    let state = Arc::new(std::sync::Mutex::new(MockLanState {
        wait_out_idle_polls: true,
        ..MockLanState::default()
    }));
    {
        let mut guard = state.lock().unwrap();
        guard.replies.insert(fast_gw, (fast_mac, observed));
        guard.replies.insert(shared_gw, (shared_mac, observed));
        guard
            .reply_delays
            .insert(shared_gw, Duration::from_millis(80));
        guard.gateway_overrides.insert(fast_target, fast_gw);
        guard.gateway_overrides.insert(silent_target, silent_gw);
        guard
            .gateway_overrides
            .insert(shared_expired_target, shared_gw);
        guard
            .gateway_overrides
            .insert(shared_timely_target, shared_gw);
    }

    let providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: None,
        second_interface: None,
        state: Arc::clone(&state),
    };
    let targets = [
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
    ];
    let client = Client::new(
        builtin::registry(),
        allow_destinations(&[
            "198.51.100.1",
            "198.51.100.2",
            "198.51.100.3",
            "198.51.100.4",
            "192.0.2.251",
            "192.0.2.252",
            "192.0.2.253",
        ]),
        crate::ProviderSet::packet(
            providers.clone(),
            providers.clone(),
            providers.clone(),
            providers,
        )
        .with_resolver(crate::target::SystemResolver),
    )
    .with_neighbor_options(crate::neighbor::Options {
        max_attempts: 1,
        attempt_timeout: Duration::from_millis(200),
        ..crate::neighbor::Options::default()
    })
    .unwrap();
    let request = Request {
        max_in_flight: 4,
        targets: selection_of(&targets),
        target_sources: Vec::new(),
        endpoints: Vec::new(),
        tcp_scan: TcpScan::default(),
        sctp_scan: crate::scan::SctpScan::default(),
        discovery: discovery::Options::default(),
        udp_payload: bytes::Bytes::new(),
        udp_profiles: Default::default(),
        address_family: Family::Any,
        attempts: 1,
        adaptive: None,
        timeout: Duration::from_millis(200),
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };

    let operation = crate::engine::operation::Operation::new(&client, Duration::from_secs(2));
    let mut executor = ClientExecutor::new(&client, &request, &operation);
    let selected = [
        SelectedAddress::new(IpAddr::V4(fast_target)),
        SelectedAddress::new(IpAddr::V4(silent_target)),
        SelectedAddress::new(IpAddr::V4(shared_expired_target)),
        SelectedAddress::new(IpAddr::V4(shared_timely_target)),
    ];
    let start = Instant::now();
    let fast_deadline = start + Duration::from_millis(40);
    let silent_deadline = start + Duration::from_millis(180);
    let shared_expired_deadline = start + Duration::from_millis(40);
    let shared_timely_deadline = start + Duration::from_millis(120);
    let deadline = Deadline::new(Duration::from_secs(2));

    let prepared = executor
        .prepare_next_hops(
            &[
                NeighborTarget {
                    index: 0,
                    target: &selected[0],
                    host_budget: Some(crate::neighbor::HostBudget::deadline(fast_deadline)),
                },
                NeighborTarget {
                    index: 1,
                    target: &selected[1],
                    host_budget: Some(crate::neighbor::HostBudget::deadline(silent_deadline)),
                },
                NeighborTarget {
                    index: 2,
                    target: &selected[2],
                    host_budget: Some(crate::neighbor::HostBudget::deadline(
                        shared_expired_deadline,
                    )),
                },
                NeighborTarget {
                    index: 3,
                    target: &selected[3],
                    host_budget: Some(crate::neighbor::HostBudget::deadline(
                        shared_timely_deadline,
                    )),
                },
            ],
            &deadline,
        )
        .unwrap();
    assert_eq!(prepared.batches.len(), 1);
    let batch = prepared.batches.into_iter().next().unwrap();
    let executed = executor
        .execute_next_hop_batch(batch, 4, None, &deadline)
        .unwrap();

    let finished = Instant::now();
    assert!(
        finished >= fast_deadline && finished >= shared_timely_deadline,
        "silent entry should have kept the batch open past the timely hosts' deadlines"
    );

    let mut by_index: HashMap<usize, NextHopBatchOutcome> = executed
        .outcomes
        .into_iter()
        .map(|item| (item.index, item.outcome))
        .collect();
    assert!(matches!(
        by_index.remove(&0),
        Some(NextHopBatchOutcome::Resolved)
    ));
    assert!(matches!(
        by_index.remove(&1),
        Some(NextHopBatchOutcome::HostExpired)
    ));
    assert!(matches!(
        by_index.remove(&2),
        Some(NextHopBatchOutcome::HostExpired)
    ));
    assert!(matches!(
        by_index.remove(&3),
        Some(NextHopBatchOutcome::Resolved)
    ));
}

#[test]
fn batch_errors_preserve_failing_non_anchor_target() {
    use crate::scan::executor::{ClientExecutor, NeighborTarget};
    use crate::scan::{Collector, Limits, TcpScan, discovery};
    use crate::target::Family;
    use packetcraftr_core::protocol::builtin;

    let first_lan = Ipv4Addr::new(192, 0, 2, 10);
    let second_lan = Ipv4Addr::new(192, 0, 2, 20);
    let state = Arc::new(std::sync::Mutex::new(MockLanState {
        fail_arp_for: Some(second_lan),
        ..MockLanState::default()
    }));
    let providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: None,
        second_interface: None,
        state: Arc::clone(&state),
    };
    let client = Client::new(
        builtin::registry(),
        allow_destinations(&["192.0.2.10", "192.0.2.20"]),
        crate::ProviderSet::packet(
            providers.clone(),
            providers.clone(),
            providers.clone(),
            providers,
        )
        .with_resolver(crate::target::SystemResolver),
    );
    let discovery_request = Request {
        max_in_flight: 4,
        targets: selection_of(&["192.0.2.10", "192.0.2.20"]),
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
        attempts: 1,
        adaptive: None,
        timeout: Duration::from_millis(200),
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };
    let mut collector = Collector::default();
    let err = client
        .scan(discovery_request.clone(), &mut collector)
        .unwrap_err();
    assert!(
        matches!(err, Error::Neighbor { address, .. } if address == IpAddr::V4(second_lan)),
        "expected discovery failure on {second_lan}, got {err:?}"
    );

    let first_routed = Ipv4Addr::new(198, 51, 100, 10);
    let second_routed = Ipv4Addr::new(198, 51, 100, 20);
    let first_gw = Ipv4Addr::new(192, 0, 2, 251);
    let second_gw = Ipv4Addr::new(192, 0, 2, 252);
    let routed_state = Arc::new(std::sync::Mutex::new(MockLanState {
        fail_arp_for: Some(second_gw),
        ..MockLanState::default()
    }));
    {
        let mut guard = routed_state.lock().unwrap();
        guard.gateway_overrides.insert(first_routed, first_gw);
        guard.gateway_overrides.insert(second_routed, second_gw);
    }
    let routed_providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: None,
        second_interface: None,
        state: Arc::clone(&routed_state),
    };
    let routed_client = Client::new(
        builtin::registry(),
        allow_destinations(&[
            "198.51.100.10",
            "198.51.100.20",
            "192.0.2.251",
            "192.0.2.252",
        ]),
        crate::ProviderSet::packet(
            routed_providers.clone(),
            routed_providers.clone(),
            routed_providers.clone(),
            routed_providers,
        )
        .with_resolver(crate::target::SystemResolver),
    );
    let routed_request = Request {
        targets: selection_of(&["198.51.100.10", "198.51.100.20"]),
        discovery: discovery::Options::default(),
        ..discovery_request
    };
    let operation =
        crate::engine::operation::Operation::new(&routed_client, Duration::from_secs(2));
    let mut executor = ClientExecutor::new(&routed_client, &routed_request, &operation);
    let selected = [
        SelectedAddress::new(IpAddr::V4(first_routed)),
        SelectedAddress::new(IpAddr::V4(second_routed)),
    ];
    let deadline = Deadline::new(Duration::from_secs(2));
    let prepared = executor
        .prepare_next_hops(
            &[
                NeighborTarget {
                    index: 0,
                    target: &selected[0],
                    host_budget: None,
                },
                NeighborTarget {
                    index: 1,
                    target: &selected[1],
                    host_budget: None,
                },
            ],
            &deadline,
        )
        .unwrap();
    assert_eq!(prepared.batches.len(), 1);
    let batch = prepared.batches.into_iter().next().unwrap();
    let (failed_addr, _) = match executor.execute_next_hop_batch(batch, 4, None, &deadline) {
        Ok(_) => panic!("expected next-hop batch send failure"),
        Err(err) => err,
    };
    assert_eq!(failed_addr, IpAddr::V4(second_routed));
    assert_ne!(failed_addr, IpAddr::V4(first_routed));
    assert_ne!(failed_addr, IpAddr::V4(first_lan));

    let shared_gw = Ipv4Addr::new(192, 0, 2, 254);
    let second_source = Ipv4Addr::new(192, 0, 2, 2);
    let shared_state = Arc::new(std::sync::Mutex::new(MockLanState {
        fail_arp_for_source: Some(second_source),
        ..MockLanState::default()
    }));
    {
        let mut guard = shared_state.lock().unwrap();
        guard.gateway_overrides.insert(first_routed, shared_gw);
        guard.gateway_overrides.insert(second_routed, shared_gw);
        guard.source_overrides.insert(second_routed, second_source);
    }
    let shared_providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: None,
        second_interface: None,
        state: Arc::clone(&shared_state),
    };
    let shared_client = Client::new(
        builtin::registry(),
        allow_destinations(&["198.51.100.10", "198.51.100.20", "192.0.2.254"]),
        crate::ProviderSet::packet(
            shared_providers.clone(),
            shared_providers.clone(),
            shared_providers.clone(),
            shared_providers,
        )
        .with_resolver(crate::target::SystemResolver),
    );
    let shared_operation =
        crate::engine::operation::Operation::new(&shared_client, Duration::from_secs(2));
    let mut shared_executor =
        ClientExecutor::new(&shared_client, &routed_request, &shared_operation);
    let shared_prepared = shared_executor
        .prepare_next_hops(
            &[
                NeighborTarget {
                    index: 0,
                    target: &selected[0],
                    host_budget: None,
                },
                NeighborTarget {
                    index: 1,
                    target: &selected[1],
                    host_budget: None,
                },
            ],
            &deadline,
        )
        .unwrap();
    assert_eq!(shared_prepared.batches.len(), 1);
    let shared_batch = shared_prepared.batches.into_iter().next().unwrap();
    let (shared_failed_addr, _) =
        match shared_executor.execute_next_hop_batch(shared_batch, 4, None, &deadline) {
            Ok(_) => panic!("expected shared-gateway distinct-source batch failure"),
            Err(err) => err,
        };
    assert_eq!(shared_failed_addr, IpAddr::V4(second_routed));
}

#[test]
fn slow_route_preflight_does_not_expire_start_on_send_adaptive_host() {
    use crate::probe::Endpoint;
    use crate::scan::executor::{ClientExecutor, NeighborTarget, NextHopBatchOutcome};
    use crate::scan::{Collector, Limits, TcpScan, discovery};
    use crate::target::Family;
    use packetcraftr_core::protocol::builtin;

    let target_ip = Ipv4Addr::new(192, 0, 2, 30);
    let target_mac = MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x30]);
    let observed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_500);
    let host_timeout = Duration::from_millis(40);
    let preflight_delay = Duration::from_millis(80);

    let state = Arc::new(std::sync::Mutex::new(MockLanState::default()));
    {
        let mut guard = state.lock().unwrap();
        guard.replies.insert(target_ip, (target_mac, observed));
        guard.route_lookup_delays.insert(target_ip, preflight_delay);
    }

    let providers = MockLanProviders {
        interface: packetcraftr_netio::interface::Id {
            index: 1,
            name: "eth0".to_owned(),
        },
        source_ip: Ipv4Addr::new(192, 0, 2, 1),
        source_mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        gateway: None,
        second_interface: None,
        state: Arc::clone(&state),
    };
    let client = Client::new(
        builtin::registry(),
        allow_destinations(&["192.0.2.30"]),
        crate::ProviderSet::packet(
            providers.clone(),
            providers.clone(),
            providers.clone(),
            providers,
        )
        .with_resolver(crate::target::SystemResolver),
    );
    let timeout = Duration::from_millis(20);
    let request = Request {
        max_in_flight: 1,
        targets: selection_of(&["192.0.2.30"]),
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
        adaptive: Some(Adaptive {
            min_timeout: timeout,
            max_timeout: timeout,
            min_window: 1,
            initial_window: 1,
            host_timeout,
            retry_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(1),
        }),
        timeout,
        probes_per_second: None,
        limits: Limits::default(),
        route: crate::route::Options::default(),
        collection: crate::exchange::Collection::default(),
    };

    let report = client
        .scan(request.clone(), &mut Collector::default())
        .unwrap();
    {
        let guard = state.lock().unwrap();
        assert_eq!(guard.arp_requests, vec![target_ip]);
        assert_eq!(guard.ipv4_probes, vec![(target_mac, target_ip)]);
    }
    assert_eq!(report.stats.packets_attempted, 2);

    state
        .lock()
        .unwrap()
        .route_lookup_delays
        .insert(target_ip, preflight_delay);
    let operation = crate::engine::operation::Operation::new(&client, Duration::from_secs(2));
    let mut executor = ClientExecutor::new(&client, &request, &operation);
    let selected = SelectedAddress::new(IpAddr::V4(target_ip));
    let deadline = Deadline::new(Duration::from_secs(2));
    let prepared = executor
        .prepare_next_hops(
            &[NeighborTarget {
                index: 0,
                target: &selected,
                host_budget: Some(crate::neighbor::HostBudget::deadline(
                    Instant::now() + host_timeout,
                )),
            }],
            &deadline,
        )
        .unwrap();
    assert!(prepared.batches.is_empty());
    assert_eq!(prepared.immediate.len(), 1);
    assert!(matches!(
        prepared.immediate[0].outcome,
        NextHopBatchOutcome::HostExpired
    ));
}
