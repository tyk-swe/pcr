// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::IpAddr;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};

use bytes::Bytes;
use packetcraftr_core::frame::LinkType;

use super::{Context, DisabledSlot, Preparation, Reuse, SlotBackend, Unified};
use crate::{
    Error,
    interface::Id as InterfaceId,
    link::{Capability, Mode},
    route::{Decision, Scope, SelectionReason},
    transmit::{Outbound, Provider, Report, Route},
};

fn decision() -> Decision {
    Decision {
        interface: InterfaceId {
            name: "test0".to_owned(),
            index: 1,
        },
        source_mac: None,
        selected_source: None,
        preferred_source: None,
        next_hop: None,
        selection_reason: SelectionReason::OnLink,
        destination_scope: Scope::Link,
        mtu: 1500,
        capability: Capability::Layer2AndLayer3,
        link_type: LinkType::ETHERNET,
    }
}

fn route<'a>(decision: &'a Decision, mode: Mode) -> Route<'a> {
    Route {
        decision,
        mode,
        lookup_destination: None,
    }
}

#[derive(Default)]
struct Counts {
    verifies: AtomicUsize,
    interface_checks: AtomicUsize,
    opens: AtomicUsize,
    sends: AtomicUsize,
    fallbacks: AtomicUsize,
    drops: AtomicUsize,
    namespace: AtomicUsize,
    generation: AtomicUsize,
    unavailable: AtomicBool,
    fail_open: AtomicBool,
    bad_interface: AtomicBool,
    change_interface_on_open: AtomicBool,
    partial_send: AtomicBool,
    pause: Option<Arc<(Barrier, Barrier)>>,
}

struct TestContext {
    counts: Arc<Counts>,
    namespace: usize,
}

impl TestContext {
    fn new(counts: Arc<Counts>) -> Self {
        let namespace = counts.namespace.load(SeqCst);
        Self { counts, namespace }
    }
}

impl Context for TestContext {
    fn verify(&mut self) -> Result<Reuse, Error> {
        self.counts.verifies.fetch_add(1, SeqCst);
        if self.counts.unavailable.load(SeqCst) {
            return Ok(Reuse::Unavailable);
        }
        if self.counts.namespace.load(SeqCst) != self.namespace {
            return Err(Error::Send {
                message: "network namespace changed".to_owned(),
                source: None,
            });
        }
        Ok(Reuse::Verified)
    }
}

struct TestResource {
    counts: Arc<Counts>,
    generation: usize,
}

impl Drop for TestResource {
    fn drop(&mut self) {
        self.counts.drops.fetch_add(1, SeqCst);
    }
}

struct TestBackend {
    counts: Arc<Counts>,
    mode: Mode,
}

impl TestBackend {
    fn new(counts: Arc<Counts>, mode: Mode) -> Self {
        Self { counts, mode }
    }
}

impl SlotBackend for TestBackend {
    type Key = (InterfaceId, Option<IpAddr>);
    type Packet<'a> = Outbound<'a>;
    type Resource = TestResource;

    fn prepare<'a>(
        &self,
        outbound: Outbound<'a>,
    ) -> Result<Preparation<Self::Key, Outbound<'a>>, Error> {
        let matches_mode = match (self.mode, outbound) {
            (Mode::Layer2, Outbound::Layer2(_)) => true,
            (Mode::Layer3, Outbound::Layer3(frame)) => frame.route().decision.interface.index == 1,
            _ => false,
        };
        if !matches_mode {
            return Ok(Preparation::Fallback);
        }
        let route = outbound.route();
        Ok(Preparation::Reusable {
            key: (route.decision.interface.clone(), route.lookup_destination),
            packet: outbound,
        })
    }

    fn verify_interface(&self, _key: &Self::Key) -> Result<(), Error> {
        self.counts.interface_checks.fetch_add(1, SeqCst);
        if self.counts.bad_interface.load(SeqCst) {
            return Err(Error::Send {
                message: "interface identity changed".to_owned(),
                source: None,
            });
        }
        Ok(())
    }

    fn open(&self, _: &Outbound<'_>) -> Result<Option<Self::Resource>, Error> {
        self.counts.opens.fetch_add(1, SeqCst);
        if self.counts.fail_open.load(SeqCst) {
            return Err(Error::Send {
                message: "open failed".to_owned(),
                source: None,
            });
        }
        if self.counts.change_interface_on_open.load(SeqCst) {
            self.counts.bad_interface.store(true, SeqCst);
        }
        Ok(Some(TestResource {
            counts: self.counts.clone(),
            generation: self.counts.generation.load(SeqCst),
        }))
    }

    fn send(&self, resource: &mut Self::Resource, outbound: Outbound<'_>) -> Result<Report, Error> {
        self.counts.sends.fetch_add(1, SeqCst);
        if let Some(pause) = &self.counts.pause {
            pause.0.wait();
            pause.1.wait();
        }
        if resource.generation != self.counts.generation.load(SeqCst) {
            return Err(Error::Send {
                message: "device removed".to_owned(),
                source: None,
            });
        }
        if self.counts.partial_send.load(SeqCst) {
            return Err(Error::PartialSend {
                expected: outbound.bytes().len(),
                actual: 2,
            });
        }
        Ok(Report::committed(
            outbound.bytes().len(),
            outbound.bytes().clone(),
        ))
    }
}

struct TestFallback(Arc<Counts>);

impl Provider for TestFallback {
    fn send(&self, outbound: Outbound<'_>) -> Result<Report, Error> {
        self.0.fallbacks.fetch_add(1, SeqCst);
        Ok(Report::committed(
            outbound.bytes().len(),
            outbound.bytes().clone(),
        ))
    }
}

fn layer2_session(counts: &Arc<Counts>) -> impl Provider {
    Unified::new(
        TestContext::new(counts.clone()),
        TestBackend::new(counts.clone(), Mode::Layer2),
        DisabledSlot,
        TestFallback(counts.clone()),
    )
}

#[test]
fn session_reuses_resource_until_device_loss() {
    let counts = Arc::new(Counts::default());
    let session = layer2_session(&counts);
    let decision = decision();
    let bytes = Bytes::from_static(b"packet bytes");
    let original = Outbound::try_new(&bytes, route(&decision, Mode::Layer2)).unwrap();
    for _ in 0..8 {
        session
            .send(original)
            .unwrap()
            .validate_exact(&bytes)
            .unwrap();
    }
    assert_eq!(counts.opens.load(SeqCst), 1);
    assert_eq!(counts.sends.load(SeqCst), 8);
    assert_eq!(counts.interface_checks.load(SeqCst), 9);

    let mut other = decision.clone();
    other.interface.index += 1;
    let other_interface = Outbound::try_new(&bytes, route(&other, Mode::Layer2)).unwrap();
    session
        .send(other_interface)
        .unwrap()
        .validate_exact(&bytes)
        .unwrap();
    assert_eq!(counts.interface_checks.load(SeqCst), 10);
    counts.namespace.store(1, SeqCst);
    assert!(session.send(original).is_err());
    let layer3 = Outbound::try_new(&bytes, route(&decision, Mode::Layer3)).unwrap();
    assert!(session.send(layer3).is_err());
    counts.namespace.store(0, SeqCst);
    session
        .send(layer3)
        .unwrap()
        .validate_exact(&bytes)
        .unwrap();
    for destination in ["192.0.2.1", "2001:db8::1"] {
        let mut other_family = route(&decision, Mode::Layer2);
        other_family.lookup_destination = Some(destination.parse().unwrap());
        let outbound = Outbound::try_new(&bytes, other_family).unwrap();
        session
            .send(outbound)
            .unwrap()
            .validate_exact(&bytes)
            .unwrap();
    }
    assert_eq!(counts.fallbacks.load(SeqCst), 4);
    assert_eq!(counts.opens.load(SeqCst), 1);

    counts.generation.store(1, SeqCst);
    assert!(session.send(original).is_err());
    assert_eq!(counts.drops.load(SeqCst), 1);
    assert!(session.send(original).is_err());
    assert_eq!(counts.sends.load(SeqCst), 9);
    session
        .send(other_interface)
        .unwrap()
        .validate_exact(&bytes)
        .unwrap();
    assert_eq!(counts.fallbacks.load(SeqCst), 5);
    counts.generation.store(0, SeqCst);
    assert!(session.send(original).is_err());
    assert_eq!(counts.opens.load(SeqCst), 1);
    assert_eq!(counts.sends.load(SeqCst), 9);
    drop(session);
    assert_eq!(counts.drops.load(SeqCst), 1);
}

#[test]
fn failed_initialization_releases_resource() {
    let counts = Arc::new(Counts::default());
    counts.fail_open.store(true, SeqCst);
    let session = layer2_session(&counts);
    let decision = decision();
    let bytes = Bytes::from_static(b"packet");
    let outbound = Outbound::try_new(&bytes, route(&decision, Mode::Layer2)).unwrap();
    assert!(session.send(outbound).is_err());
    assert_eq!(counts.sends.load(SeqCst), 0);
    counts.fail_open.store(false, SeqCst);
    session.send(outbound).unwrap();
    drop(session);
    assert_eq!(counts.opens.load(SeqCst), 2);
    assert_eq!(counts.drops.load(SeqCst), 1);
}

#[test]
fn partial_send_preserves_evidence_without_retry() {
    use packetcraftr_core::error::Classified;
    let counts = Arc::new(Counts::default());
    counts.partial_send.store(true, SeqCst);
    let session = layer2_session(&counts);
    let decision = decision();
    let bytes = Bytes::from_static(b"packet");
    let outbound = Outbound::try_new(&bytes, route(&decision, Mode::Layer2)).unwrap();
    for _ in 0..2 {
        let error = session.send(outbound).unwrap_err();
        assert!(matches!(
            error,
            Error::PartialSend {
                expected: 6,
                actual: 2
            }
        ));
        assert_eq!(error.classification().code, crate::code::IoPartialSend);
    }
    assert_eq!(counts.sends.load(SeqCst), 1);
    assert_eq!(counts.drops.load(SeqCst), 1);
}

#[test]
fn concurrent_sends_cannot_open_another_resource() {
    let barriers = Arc::new((Barrier::new(2), Barrier::new(2)));
    let counts = Arc::new(Counts {
        pause: Some(barriers.clone()),
        ..Counts::default()
    });
    let session = layer2_session(&counts);
    let decision = decision();
    let bytes = Bytes::from_static(b"packet");
    let outbound = Outbound::try_new(&bytes, route(&decision, Mode::Layer2)).unwrap();
    std::thread::scope(|scope| {
        let first = scope.spawn(|| session.send(outbound));
        barriers.0.wait();
        assert!(session.send(outbound).is_err());
        barriers.1.wait();
        first.join().unwrap().unwrap();
    });
    assert_eq!(counts.opens.load(SeqCst), 1);
    assert_eq!(counts.sends.load(SeqCst), 1);
}

#[test]
fn unified_session_verifies_context_once_per_send_and_isolates_slots() {
    let context_counts = Arc::new(Counts::default());
    let l2_counts = Arc::new(Counts::default());
    let l3_counts = Arc::new(Counts::default());
    let fallback_counts = Arc::new(Counts::default());

    let session = Unified::new(
        TestContext::new(context_counts.clone()),
        TestBackend::new(l2_counts.clone(), Mode::Layer2),
        TestBackend::new(l3_counts.clone(), Mode::Layer3),
        TestFallback(fallback_counts.clone()),
    );

    let loopback = decision();
    let mut non_loopback = decision();
    non_loopback.interface.index = 2;
    let bytes = Bytes::from_static(b"packet");

    let l2 = Outbound::try_new(&bytes, route(&loopback, Mode::Layer2)).unwrap();
    let l3_loopback = Outbound::try_new(&bytes, route(&loopback, Mode::Layer3)).unwrap();
    let l3_other = Outbound::try_new(&bytes, route(&non_loopback, Mode::Layer3)).unwrap();

    session.send(l2).unwrap();
    assert_eq!(context_counts.verifies.load(SeqCst), 1);
    assert_eq!(l2_counts.opens.load(SeqCst), 1);
    assert_eq!(l2_counts.interface_checks.load(SeqCst), 2);

    session.send(l2).unwrap();
    assert_eq!(context_counts.verifies.load(SeqCst), 2);
    assert_eq!(l2_counts.opens.load(SeqCst), 1);
    assert_eq!(l2_counts.sends.load(SeqCst), 2);
    assert_eq!(l2_counts.interface_checks.load(SeqCst), 3);

    session.send(l3_other).unwrap();
    assert_eq!(context_counts.verifies.load(SeqCst), 3);
    assert_eq!(fallback_counts.fallbacks.load(SeqCst), 1);
    assert_eq!(l3_counts.opens.load(SeqCst), 0);

    session.send(l3_loopback).unwrap();
    assert_eq!(context_counts.verifies.load(SeqCst), 4);
    assert_eq!(l3_counts.opens.load(SeqCst), 1);
    assert_eq!(l3_counts.interface_checks.load(SeqCst), 2);

    session.send(l3_loopback).unwrap();
    assert_eq!(context_counts.verifies.load(SeqCst), 5);
    assert_eq!(l3_counts.sends.load(SeqCst), 2);
    assert_eq!(l3_counts.interface_checks.load(SeqCst), 3);

    // Invalidating L2 slot does not disturb L3 slot.
    l2_counts.generation.store(1, SeqCst);
    assert!(session.send(l2).is_err());
    assert_eq!(context_counts.verifies.load(SeqCst), 6);
    assert_eq!(l2_counts.drops.load(SeqCst), 1);
    assert_eq!(l3_counts.drops.load(SeqCst), 0);

    session.send(l3_loopback).unwrap();
    assert_eq!(context_counts.verifies.load(SeqCst), 7);
    assert_eq!(l3_counts.sends.load(SeqCst), 3);

    drop(session);
    assert_eq!(l2_counts.drops.load(SeqCst), 1);
    assert_eq!(l3_counts.drops.load(SeqCst), 1);
}

#[test]
fn post_open_interface_change_drops_resource_without_transmitting() {
    let counts = Arc::new(Counts::default());
    counts.change_interface_on_open.store(true, SeqCst);
    let session = layer2_session(&counts);
    let decision = decision();
    let bytes = Bytes::from_static(b"packet");
    let outbound = Outbound::try_new(&bytes, route(&decision, Mode::Layer2)).unwrap();

    assert!(session.send(outbound).is_err());
    assert_eq!(counts.opens.load(SeqCst), 1);
    assert_eq!(counts.drops.load(SeqCst), 1);
    assert_eq!(counts.sends.load(SeqCst), 0);

    counts.change_interface_on_open.store(false, SeqCst);
    counts.bad_interface.store(false, SeqCst);
    session.send(outbound).unwrap();
    assert_eq!(counts.opens.load(SeqCst), 2);
    assert_eq!(counts.sends.load(SeqCst), 1);
    drop(session);
    assert_eq!(counts.drops.load(SeqCst), 2);
}

#[test]
fn cached_handle_revalidates_interface_identity_before_sending() {
    let counts = Arc::new(Counts::default());
    let session = layer2_session(&counts);
    let decision = decision();
    let bytes = Bytes::from_static(b"packet");
    let outbound = Outbound::try_new(&bytes, route(&decision, Mode::Layer2)).unwrap();

    session
        .send(outbound)
        .unwrap()
        .validate_exact(&bytes)
        .unwrap();
    assert_eq!(counts.opens.load(SeqCst), 1);
    assert_eq!(counts.sends.load(SeqCst), 1);
    assert_eq!(counts.interface_checks.load(SeqCst), 2);

    counts.bad_interface.store(true, SeqCst);
    assert!(session.send(outbound).is_err());
    assert_eq!(counts.opens.load(SeqCst), 1);
    assert_eq!(counts.sends.load(SeqCst), 1);
    assert_eq!(counts.fallbacks.load(SeqCst), 0);
    assert_eq!(counts.interface_checks.load(SeqCst), 3);
}

#[test]
fn unavailable_context_dispatches_one_shot_fallback() {
    let counts = Arc::new(Counts::default());
    counts.unavailable.store(true, SeqCst);
    let session = layer2_session(&counts);
    let decision = decision();
    let bytes = Bytes::from_static(b"packet");
    let l2 = Outbound::try_new(&bytes, route(&decision, Mode::Layer2)).unwrap();
    let l3 = Outbound::try_new(&bytes, route(&decision, Mode::Layer3)).unwrap();

    session.send(l2).unwrap().validate_exact(&bytes).unwrap();
    session.send(l3).unwrap().validate_exact(&bytes).unwrap();

    assert_eq!(counts.verifies.load(SeqCst), 2);
    assert_eq!(counts.fallbacks.load(SeqCst), 2);
    assert_eq!(counts.opens.load(SeqCst), 0);
    assert_eq!(counts.interface_checks.load(SeqCst), 0);
}
