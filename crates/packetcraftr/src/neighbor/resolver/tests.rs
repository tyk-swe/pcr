// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use packetcraftr_core::budget::Cancellation;
use std::time::Instant;
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
struct Transmitter(AtomicUsize);
impl transmit::Provider for Transmitter {
    fn send(
        &self,
        outbound: transmit::Outbound<'_>,
    ) -> Result<transmit::Report, packetcraftr_netio::Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let bytes = match outbound {
            transmit::Outbound::Layer2(frame) => frame.bytes().clone(),
            _ => unreachable!(),
        };
        Ok(transmit::Report::committed(bytes.len(), bytes))
    }
}
struct Session {
    metadata: capture::Metadata,
    cancellation: Cancellation,
    cancel_before_send: bool,
    reads: Arc<AtomicUsize>,
}
impl capture::Session for Session {
    fn metadata(&self) -> &capture::Metadata {
        &self.metadata
    }
    fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }
    fn next_captured_frame(
        &mut self,
        deadline: &Deadline,
    ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.cancel_before_send || !deadline.limit().is_zero() {
            self.cancellation.cancel();
            if !self.cancel_before_send {
                // The wait itself has no cancellation; its parent must retain it.
                assert!(deadline.cancellation().is_none());
                assert!(deadline.check_cancelled().is_err());
            }
        }
        Ok(None)
    }
    fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }
    fn stats(&self) -> capture::Stats {
        Default::default()
    }
}
struct Captures;
impl capture::Provider for Captures {
    type Capture = Session;
    fn arm_capture(
        &self,
        _: &capture::Request,
        _: &Deadline,
    ) -> Result<Session, packetcraftr_netio::Error> {
        unreachable!()
    }
}
#[test]
fn incomplete_capture_identity_skips_provider() {
    for interface in [
        packetcraftr_netio::interface::Id {
            name: String::new(),
            index: 1,
        },
        packetcraftr_netio::interface::Id {
            name: "test0".into(),
            index: 0,
        },
    ] {
        let request = Request {
            interface,
            interface_source: "192.168.1.1".parse().unwrap(),
            interface_mac: MacAddress([2, 0, 0, 0, 0, 1]),
            target: "192.168.1.2".parse().unwrap(),
            vlan_tags: vec![],
            mtu: 1500,
            link_type: packetcraftr_core::frame::LinkType::ETHERNET,
        };
        let transmitter = Transmitter(AtomicUsize::new(0));
        let state = State::default();
        // Captures::arm_capture panics if the validation boundary is bypassed.
        let result = state
            .over(&transmitter, &Captures)
            .resolve(&request, &Deadline::new(Duration::from_secs(1)));
        assert!(result.is_err());
        assert_eq!(transmitter.0.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn parent_cancellation_stops_reads_and_attempts() {
    for cancel_before_send in [false, true] {
        let request = Request {
            interface: packetcraftr_netio::interface::Id {
                name: "test0".into(),
                index: 1,
            },
            interface_source: "192.168.1.1".parse().unwrap(),
            interface_mac: MacAddress([2, 0, 0, 0, 0, 1]),
            target: "192.168.1.2".parse().unwrap(),
            vlan_tags: vec![],
            mtu: 1500,
            link_type: packetcraftr_core::frame::LinkType::ETHERNET,
        };
        let cancellation = Cancellation::default();
        let parent =
            Deadline::new(Duration::from_secs(1)).with_cancellation(Some(cancellation.clone()));
        let deadline = Deadline::new(Duration::from_secs(1)).with_parent(Some(Arc::new(parent)));
        let reads = Arc::new(AtomicUsize::new(0));
        let capture = Armed(std::sync::Mutex::new(Some(Session {
            metadata: capture::Metadata {
                interface: request.interface.clone(),
                link_type: request.link_type,
                snap_length: 1500,
                native: Default::default(),
            },
            cancellation,
            cancel_before_send,
            reads: Arc::clone(&reads),
        })));
        let transmitter = Transmitter(AtomicUsize::new(0));
        let error = State::default()
            .over(&transmitter, &capture)
            .resolve(&request, &deadline)
            .unwrap_err();
        let Error::Io {
            spent: Some(spent),
            source,
            ..
        } = error
        else {
            panic!("cancellation must not read as an unanswered resolution: {error:?}");
        };
        let expected = u32::from(!cancel_before_send);
        assert!(matches!(source, packetcraftr_netio::Error::Cancelled(_)));
        assert_eq!(spent.attempts, expected);
        assert_eq!(transmitter.0.load(Ordering::SeqCst), expected as usize);
        assert_eq!(
            reads.load(Ordering::SeqCst),
            if cancel_before_send { 1 } else { 2 }
        );
    }
}

struct InterruptedSession {
    metadata: capture::Metadata,
    cancellation: Cancellation,
    reads: usize,
    elapsed: Option<Arc<std::sync::Mutex<Duration>>>,
}

impl capture::Session for InterruptedSession {
    fn metadata(&self) -> &capture::Metadata {
        &self.metadata
    }

    fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }

    fn next_captured_frame(
        &mut self,
        deadline: &Deadline,
    ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
        self.reads += 1;
        match self.reads {
            1 => Ok(None),
            2 => {
                if let Some(elapsed) = &self.elapsed {
                    *elapsed.lock().unwrap() = Duration::from_secs(2);
                }
                Ok(Some(capture::Captured::new(
                    Frame::new(
                        Some(std::time::SystemTime::now()),
                        self.metadata.link_type,
                        [0_u8; 60].to_vec(),
                    )
                    .unwrap(),
                    Some(Instant::now()),
                )))
            }
            _ => {
                self.cancellation.cancel();
                Err(deadline.check_cancelled().unwrap_err().into())
            }
        }
    }

    fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }

    fn stats(&self) -> capture::Stats {
        Default::default()
    }
}

struct Armed<S>(std::sync::Mutex<Option<S>>);

impl<S: capture::Session + Send> capture::Provider for Armed<S> {
    type Capture = S;

    fn arm_capture(
        &self,
        _: &capture::Request,
        _: &Deadline,
    ) -> Result<Self::Capture, packetcraftr_netio::Error> {
        Ok(self.0.lock().unwrap().take().unwrap())
    }
}

#[test]
fn interrupted_read_preserves_attempt_and_evidence() {
    let request = Request {
        interface: packetcraftr_netio::interface::Id {
            name: "test0".into(),
            index: 1,
        },
        interface_source: "192.168.1.1".parse().unwrap(),
        interface_mac: MacAddress([2, 0, 0, 0, 0, 1]),
        target: "192.168.1.2".parse().unwrap(),
        vlan_tags: vec![],
        mtu: 1500,
        link_type: packetcraftr_core::frame::LinkType::ETHERNET,
    };
    let cancellation = Cancellation::default();
    let parent =
        Deadline::new(Duration::from_secs(1)).with_cancellation(Some(cancellation.clone()));
    let deadline = Deadline::new(Duration::from_secs(1)).with_parent(Some(Arc::new(parent)));
    let capture = Armed(std::sync::Mutex::new(Some(InterruptedSession {
        metadata: capture::Metadata {
            interface: request.interface.clone(),
            link_type: request.link_type,
            snap_length: 1500,
            native: Default::default(),
        },
        cancellation,
        reads: 0,
        elapsed: None,
    })));
    let transmitter = Transmitter(AtomicUsize::new(0));
    let error = State::default()
        .over(&transmitter, &capture)
        .resolve(&request, &deadline)
        .unwrap_err();
    let Error::Io {
        spent: Some(spent),
        source,
        ..
    } = error
    else {
        panic!("expected an interrupted capture read");
    };
    assert_eq!(spent.attempts, 1);
    assert_eq!(transmitter.0.load(Ordering::SeqCst), 1);
    assert_eq!(spent.captured.len(), 1);
    assert_eq!(spent.captured[0].bytes().as_ref(), [0_u8; 60]);
    assert!(matches!(source, packetcraftr_netio::Error::Cancelled(_)));
}

#[test]
fn dequeued_frame_survives_wait_interruption() {
    let request = Request {
        interface: packetcraftr_netio::interface::Id {
            name: "test0".into(),
            index: 1,
        },
        interface_source: "192.168.1.1".parse().unwrap(),
        interface_mac: MacAddress([2, 0, 0, 0, 0, 1]),
        target: "192.168.1.2".parse().unwrap(),
        vlan_tags: vec![],
        mtu: 1500,
        link_type: packetcraftr_core::frame::LinkType::ETHERNET,
    };
    let started = Instant::now();
    let elapsed = Arc::new(std::sync::Mutex::new(Duration::ZERO));
    let clock = Arc::clone(&elapsed);
    let deadline = Deadline::with_time_source(Duration::from_secs(1), move || {
        started + *clock.lock().unwrap()
    });
    let decision = discovery_decision(&request);
    let bytes = build_request_frame(&request).unwrap();
    let transmitter = Transmitter(AtomicUsize::new(0));
    let mut session = InterruptedSession {
        metadata: capture::Metadata {
            interface: request.interface.clone(),
            link_type: request.link_type,
            snap_length: 1500,
            native: Default::default(),
        },
        cancellation: Cancellation::default(),
        reads: 0,
        elapsed: Some(elapsed),
    };
    let outcome = State::default()
        .over(&transmitter, &Captures)
        .exchange(
            &request,
            &bytes,
            transmit::Route {
                decision: &decision,
                mode: Mode::Layer2,
                lookup_destination: None,
            },
            &mut session,
            &deadline,
        )
        .unwrap();
    assert_eq!(outcome.attempts, 1);
    assert_eq!(outcome.captured.len(), 1);
    assert_eq!(outcome.captured[0].bytes().as_ref(), [0_u8; 60]);
    assert!(!outcome.evidence_truncated);
}

struct SilentSession {
    metadata: capture::Metadata,
}

impl capture::Session for SilentSession {
    fn metadata(&self) -> &capture::Metadata {
        &self.metadata
    }

    fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }

    fn next_captured_frame(
        &mut self,
        _: &Deadline,
    ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
        Ok(None)
    }

    fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }

    fn stats(&self) -> capture::Stats {
        Default::default()
    }
}

struct SilentCapture(capture::Metadata);

impl capture::Provider for SilentCapture {
    type Capture = SilentSession;

    fn arm_capture(
        &self,
        _: &capture::Request,
        _: &Deadline,
    ) -> Result<SilentSession, packetcraftr_netio::Error> {
        Ok(SilentSession {
            metadata: self.0.clone(),
        })
    }
}

#[test]
fn not_found_stats_count_every_request_frame() {
    let request = Request {
        interface: packetcraftr_netio::interface::Id {
            name: "test0".into(),
            index: 1,
        },
        interface_source: "192.168.1.1".parse().unwrap(),
        interface_mac: MacAddress([2, 0, 0, 0, 0, 1]),
        target: "192.168.1.2".parse().unwrap(),
        vlan_tags: vec![],
        mtu: 1500,
        link_type: packetcraftr_core::frame::LinkType::ETHERNET,
    };
    let capture = SilentCapture(capture::Metadata {
        interface: request.interface.clone(),
        link_type: request.link_type,
        snap_length: 1500,
        native: Default::default(),
    });
    let transmitter = Transmitter(AtomicUsize::new(0));
    let error = State::default()
        .over(&transmitter, &capture)
        .resolve(&request, &Deadline::new(Duration::from_secs(1)))
        .unwrap_err();
    let Error::NotFound {
        attempts,
        request_bytes,
        ..
    } = &error
    else {
        panic!("expected an unanswered neighbor resolution");
    };
    let frame_bytes = build_request_frame(&request).unwrap().len();
    assert_eq!(*request_bytes, frame_bytes);
    assert!(*attempts > 0);
    let stats = error.exchange_stats(Duration::ZERO).unwrap();
    assert_eq!(stats.packets_attempted, u64::from(*attempts));
    assert_eq!(stats.bytes, u64::from(*attempts) * frame_bytes as u64);
}

fn cache_key(index: u16) -> NeighborCacheKey {
    NeighborCacheKey::from(&neighbor(index))
}

fn cache_options(capacity: usize, ttl: u64) -> Options {
    Options {
        max_cache_entries: capacity,
        cache_ttl: Duration::from_secs(ttl),
        ..Options::default()
    }
}

#[test]
fn cache_insert_and_get_round_trip() {
    use crate::neighbor::cache::TEST_CACHE_CLOCK;
    use std::cell::Cell;

    struct RestoreClock<'a> {
        clock: &'a Cell<Option<Instant>>,
        previous: Option<Instant>,
    }

    impl Drop for RestoreClock<'_> {
        fn drop(&mut self) {
            self.clock.set(self.previous);
        }
    }

    TEST_CACHE_CLOCK.with(|clock| {
        let _restore = RestoreClock {
            clock,
            previous: clock.replace(Some(Instant::now())),
        };
        let cache = NeighborCache::default();
        let options = cache_options(2, 3600);
        let key = cache_key(1);
        let mac = MacAddress([2, 0, 0, 0, 0, 7]);
        options.validate().unwrap();

        assert_eq!(cache.get(&key).unwrap(), None);
        cache.insert(mac, key.clone(), &options).unwrap();
        assert_eq!(cache.get(&key).unwrap(), Some(mac));
        assert_eq!(cache.get(&cache_key(2)).unwrap(), None);
    });
}

#[test]
fn cache_operations_respect_individual_ttls() {
    let cache = NeighborCache::default();
    let other = NeighborCache::default();
    let start = Instant::now();
    let short = cache_options(3, 4);
    let long = cache_options(3, 20);
    let mac = MacAddress([2, 0, 0, 0, 0, 7]);
    cache.insert_at(mac, cache_key(1), &short, start).unwrap();
    cache
        .insert_at(mac, cache_key(2), &long, start + Duration::from_secs(1))
        .unwrap();
    cache
        .insert_at(mac, cache_key(3), &long, start + Duration::from_secs(2))
        .unwrap();
    assert_eq!(
        cache
            .get_at(&cache_key(1), start + Duration::from_secs(3))
            .unwrap(),
        Some(mac)
    );
    cache
        .insert_at(mac, cache_key(1), &long, start + Duration::from_secs(3))
        .unwrap();
    assert_eq!(
        cache
            .get_at(&cache_key(1), start + Duration::from_secs(4))
            .unwrap(),
        Some(mac)
    );
    assert_eq!(
        cache
            .get_at(&cache_key(2), start + Duration::from_secs(4))
            .unwrap(),
        Some(mac)
    );
    cache
        .insert_at(mac, cache_key(4), &short, start + Duration::from_secs(4))
        .unwrap();
    assert_eq!(
        cache
            .get_at(&cache_key(2), start + Duration::from_secs(4))
            .unwrap(),
        None
    );
    assert_eq!(
        cache
            .get_at(&cache_key(3), start + Duration::from_secs(4))
            .unwrap(),
        Some(mac)
    );
    assert_eq!(
        cache
            .get_at(&cache_key(4), start + Duration::from_secs(8))
            .unwrap(),
        None
    );
    assert_eq!(
        other
            .get_at(&cache_key(1), start + Duration::from_secs(4))
            .unwrap(),
        None
    );
    assert_eq!(cache.metrics().0, 2);
    assert_eq!(cache.metrics().0, cache.metrics().1);
    assert_eq!(cache.metrics().0, cache.metrics().2);
}

#[test]
fn cache_churn_matches_ttl_reference() {
    use std::collections::HashMap;

    let cache = NeighborCache::default();
    let start = Instant::now();
    let mut reference: HashMap<u16, (MacAddress, Instant, Instant, usize)> = HashMap::new();
    for step in 0..2000usize {
        let now = start + Duration::from_secs((step / 4) as u64);
        let key = ((step * 37) % 53) as u16;
        let options = cache_options(11, [3, 17, 40][step % 3]);
        let mac = MacAddress([2, 0, 0, (step / 256) as u8, step as u8, 1]);
        reference.retain(|_, (_, _, expiry, _)| *expiry > now);
        if !reference.contains_key(&key) && reference.len() >= options.max_cache_entries {
            let oldest = *reference
                .iter()
                .min_by_key(|(_, (_, inserted, _, sequence))| (*inserted, *sequence))
                .unwrap()
                .0;
            reference.remove(&oldest);
        }
        reference.insert(key, (mac, now, now + options.cache_ttl, step));
        cache.insert_at(mac, cache_key(key), &options, now).unwrap();
        for index in [key, ((step * 13) % 53) as u16, ((step * 7 + 1) % 53) as u16] {
            let expected = reference
                .get(&index)
                .filter(|(_, _, expiry, _)| *expiry > now)
                .map(|entry| entry.0);
            if expected.is_none() {
                reference.remove(&index);
            }
            assert_eq!(
                cache.get_at(&cache_key(index), now).unwrap(),
                expected,
                "step {step}, key {index}"
            );
        }
        let (entries, expiry, insertion, _) = cache.metrics();
        assert_eq!(
            (entries, expiry, insertion),
            (reference.len(), reference.len(), reference.len())
        );
    }
}

#[test]
fn cache_expiry_scales_with_changed_entries() {
    let start = Instant::now();
    let options = cache_options(4096, 100);
    let mac = MacAddress([2, 0, 0, 0, 0, 1]);
    for population in [1u16, 128, 2048] {
        let cache = NeighborCache::default();
        for index in 0..population {
            cache
                .insert_at(mac, cache_key(index), &options, start)
                .unwrap();
        }
        let before = cache.metrics().3;
        for _ in 0..1000 {
            cache
                .insert_at(mac, cache_key(0), &options, start + Duration::from_secs(1))
                .unwrap();
        }
        let (entries, expiry, insertion, visits) = cache.metrics();
        assert_eq!(
            (entries, expiry, insertion),
            (
                population as usize,
                population as usize,
                population as usize
            )
        );
        assert_eq!(visits - before, 1000);
        cache
            .insert_at(
                mac,
                cache_key(population),
                &options,
                start + Duration::from_secs(102),
            )
            .unwrap();
        let (entries, expiry, insertion, visits_after) = cache.metrics();
        assert_eq!((entries, expiry, insertion), (1, 1, 1));
        assert_eq!(visits_after - visits, population as usize + 1);
    }
}

#[test]
fn concurrent_cache_refresh_preserves_indexes() {
    let cache = Arc::new(NeighborCache::default());
    let start = Instant::now();
    let threads: Vec<_> = (0..8u16)
        .map(|index| {
            let cache = Arc::clone(&cache);
            std::thread::spawn(move || {
                let key = cache_key(index);
                let mac = MacAddress([2, 0, 0, 0, 0, index as u8]);
                let options = cache_options(8, 30);
                for _ in 0..300 {
                    cache.insert_at(mac, key.clone(), &options, start).unwrap();
                    assert_eq!(cache.get_at(&key, start).unwrap(), Some(mac));
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(
        (cache.metrics().0, cache.metrics().1, cache.metrics().2),
        (8, 8, 8)
    );
}

#[test]
fn cache_expiration_sampled_after_lock() {
    use std::sync::mpsc;

    let cache = Arc::new(NeighborCache::default());
    let start = Instant::now();
    let key = cache_key(1);
    let mac = MacAddress([2, 0, 0, 0, 0, 1]);
    cache
        .insert_at(mac, key.clone(), &cache_options(1, 5), start)
        .unwrap();
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let holder = {
        let cache = Arc::clone(&cache);
        let key = key.clone();
        std::thread::spawn(move || {
            cache
                .get_with_clock(&key, || {
                    held_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    start
                })
                .unwrap()
        })
    };
    held_rx.recv().unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let (sampled_tx, sampled_rx) = mpsc::channel();
    let reader = {
        let cache = Arc::clone(&cache);
        let key = key.clone();
        std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            cache
                .get_with_clock(&key, || {
                    sampled_tx.send(()).unwrap();
                    start + Duration::from_secs(5)
                })
                .unwrap()
        })
    };
    started_rx.recv().unwrap();
    assert!(sampled_rx.recv_timeout(Duration::from_millis(100)).is_err());
    release_tx.send(()).unwrap();
    assert_eq!(holder.join().unwrap(), Some(mac));
    assert_eq!(reader.join().unwrap(), None);
    sampled_rx.recv().unwrap();
    assert_eq!(
        (cache.metrics().0, cache.metrics().1, cache.metrics().2),
        (0, 0, 0)
    );
}

#[test]
fn cache_insertion_ttl_includes_lock_wait() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;

    let cache = Arc::new(NeighborCache::default());
    let start = Instant::now();
    let mac = MacAddress([2, 0, 0, 0, 0, 1]);
    let held_key = cache_key(1);
    let inserted_key = cache_key(2);
    let options = cache_options(2, 5);
    cache
        .insert_at(mac, held_key.clone(), &options, start)
        .unwrap();
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let holder = {
        let cache = Arc::clone(&cache);
        std::thread::spawn(move || {
            cache
                .get_with_clock(&held_key, || {
                    held_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    start
                })
                .unwrap()
        })
    };
    held_rx.recv().unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let (sampled_tx, sampled_rx) = mpsc::channel();
    let writer = {
        let cache = Arc::clone(&cache);
        let clock = Arc::clone(&clock);
        let key = inserted_key.clone();
        std::thread::spawn(move || {
            cache
                .insert_with_clock(mac, key, &options, || {
                    let elapsed = clock.load(Ordering::SeqCst);
                    sampled_tx.send(()).unwrap();
                    start + Duration::from_secs(elapsed)
                })
                .unwrap();
        })
    };
    let sampled = sampled_rx.recv_timeout(Duration::from_secs(5));
    let overflow = if start.checked_add(Duration::MAX).is_none() {
        let cache = Arc::clone(&cache);
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let options = Options {
                cache_ttl: Duration::MAX,
                ..cache_options(2, 5)
            };
            done_tx
                .send(cache.insert_at(mac, cache_key(3), &options, start).is_err())
                .unwrap();
        });
        Some((done_rx.recv_timeout(Duration::from_secs(5)), worker))
    } else {
        None
    };
    clock.store(5, Ordering::SeqCst);
    release_tx.send(()).unwrap();
    assert_eq!(holder.join().unwrap(), Some(mac));
    writer.join().unwrap();
    assert!(sampled.is_ok());
    if let Some((result, worker)) = overflow {
        worker.join().unwrap();
        assert!(result.unwrap());
    }
    assert_eq!(
        cache
            .get_at(&inserted_key, start + Duration::from_secs(5))
            .unwrap(),
        None
    );
}

fn arp_reply_frame(request: &Request, responder: MacAddress) -> Frame {
    use packetcraftr_core::build::{Builder, Options as BuildOptions};
    use packetcraftr_core::codec::Addresses;
    use packetcraftr_core::field::WireValue;
    use packetcraftr_core::packet::Packet;
    use packetcraftr_core::protocol::builtin;
    use packetcraftr_core::protocol::link::{Arp, Ethernet};
    use std::net::IpAddr;

    let (IpAddr::V4(source), IpAddr::V4(target)) = (request.interface_source, request.target)
    else {
        unreachable!()
    };
    let mut packet = Packet::default();
    packet.push(Ethernet {
        destination: request.interface_mac.0,
        source: responder.0,
        ether_type: WireValue::Auto,
    });
    packet.push(Arp {
        operation: Arp::OPERATION_REPLY,
        sender_hardware: responder.0,
        sender_protocol: target,
        target_hardware: request.interface_mac.0,
        target_protocol: source,
        ..Arp::default()
    });
    let built = Builder::new(builtin::registry())
        .build(packet, Addresses::default(), BuildOptions::default())
        .unwrap();
    Frame::new(
        Some(std::time::SystemTime::now()),
        packetcraftr_core::frame::LinkType::ETHERNET,
        built.bytes,
    )
    .unwrap()
}

struct ReplySession {
    metadata: capture::Metadata,
    reads: usize,
    reply: Frame,
}

impl capture::Session for ReplySession {
    fn metadata(&self) -> &capture::Metadata {
        &self.metadata
    }

    fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }

    fn next_captured_frame(
        &mut self,
        _: &Deadline,
    ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
        self.reads += 1;
        if self.reads < 3 {
            return Ok(None);
        }
        Ok(Some(capture::Captured::new(
            self.reply.clone(),
            Some(Instant::now()),
        )))
    }

    fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
        Ok(())
    }

    fn stats(&self) -> capture::Stats {
        Default::default()
    }
}

struct ReplyCapture(std::sync::Mutex<Option<ReplySession>>);

impl capture::Provider for ReplyCapture {
    type Capture = ReplySession;

    fn arm_capture(
        &self,
        _: &capture::Request,
        _: &Deadline,
    ) -> Result<Self::Capture, packetcraftr_netio::Error> {
        Ok(self.0.lock().unwrap().take().unwrap())
    }
}

#[test]
fn resolved_stats_count_every_request_frame() {
    let request = Request {
        interface: packetcraftr_netio::interface::Id {
            name: "test0".into(),
            index: 1,
        },
        interface_source: "192.168.1.1".parse().unwrap(),
        interface_mac: MacAddress([2, 0, 0, 0, 0, 1]),
        target: "192.168.1.2".parse().unwrap(),
        vlan_tags: vec![],
        mtu: 1500,
        link_type: packetcraftr_core::frame::LinkType::ETHERNET,
    };
    let responder = MacAddress([2, 0, 0, 0, 0, 9]);
    let capture = ReplyCapture(std::sync::Mutex::new(Some(ReplySession {
        metadata: capture::Metadata {
            interface: request.interface.clone(),
            link_type: request.link_type,
            snap_length: 1500,
            native: Default::default(),
        },
        reads: 0,
        reply: arp_reply_frame(&request, responder),
    })));
    let transmitter = Transmitter(AtomicUsize::new(0));
    let resolution = State::default()
        .over(&transmitter, &capture)
        .resolve(&request, &Deadline::new(Duration::from_secs(1)))
        .unwrap();
    assert_eq!(resolution.mac_address, responder);
    assert_eq!(resolution.attempts, 2);
    let frame_bytes = build_request_frame(&request).unwrap().len();
    assert_eq!(resolution.request_bytes, frame_bytes);
    let stats = resolution.stats(Duration::ZERO);
    assert_eq!(stats.packets_attempted, 2);
    assert_eq!(stats.bytes, 2 * frame_bytes as u64);
}

fn neighbor(index: u16) -> Request {
    let [high, low] = index.to_be_bytes();
    Request {
        interface: packetcraftr_netio::interface::Id {
            name: "test0".into(),
            index: 1,
        },
        interface_source: "192.0.2.1".parse().unwrap(),
        interface_mac: MacAddress([2, 0, 0, 0, 0, 1]),
        target: std::net::Ipv4Addr::new(198, 51, high, low).into(),
        vlan_tags: vec![],
        mtu: 1500,
        link_type: packetcraftr_core::frame::LinkType::ETHERNET,
    }
}

#[test]
fn operation_answers_outlive_shared_eviction_and_stay_pinned() {
    let shared = State::try_new(cache_options(1, 3600)).unwrap();
    let pinned = shared.for_operation(2);
    let [first, second] = [1, 2].map(|index| MacAddress([2, 0, 0, 0, 0, index]));
    pinned.remember(first, cache_key(1)).unwrap();
    pinned.remember(second, cache_key(2)).unwrap();

    assert_eq!(shared.cached(&neighbor(1)).unwrap(), None);
    assert_eq!(shared.cached(&neighbor(2)).unwrap(), Some(second));
    assert_eq!(pinned.cached(&neighbor(1)).unwrap(), Some(first));
    let repinned = pinned.for_operation(1);
    assert_eq!(repinned.cached(&neighbor(1)).unwrap(), Some(first));
    assert_eq!(repinned.cached(&neighbor(2)).unwrap(), Some(second));
    assert_eq!(pinned.fresh().cached(&neighbor(2)).unwrap(), None);
}

#[test]
fn one_attempt_resolvers_share_the_cache_and_pin_their_answers() {
    let shared = State::try_new(Options {
        max_attempts: 3,
        ..cache_options(1, 3600)
    })
    .unwrap();
    let bounds = Bounds {
        attempt_timeout: Duration::from_millis(50),
        max_frames: 8,
        max_bytes: 64 * 1024,
        snap_length: 1500,
    };
    let narrowed = shared.one_attempt(bounds, 2).unwrap();
    assert_eq!(narrowed.max_attempts(), 1);
    let [first, second] = [1, 2].map(|index| MacAddress([2, 0, 0, 0, 0, index]));
    narrowed.remember(first, cache_key(1)).unwrap();
    narrowed.remember(second, cache_key(2)).unwrap();
    assert_eq!(shared.cached(&neighbor(2)).unwrap(), Some(second));
    assert_eq!(narrowed.cached(&neighbor(1)).unwrap(), Some(first));

    let fresh = narrowed.fresh();
    assert_eq!(fresh.max_attempts(), 1);
    assert_eq!(fresh.cached(&neighbor(1)).unwrap(), None);
    assert_eq!(fresh.cached(&neighbor(2)).unwrap(), None);
}

#[test]
fn single_attempt_resolvers_keep_the_shared_cache_and_pinned_answers() {
    let bounds = Bounds {
        attempt_timeout: Duration::from_millis(50),
        max_frames: 8,
        max_bytes: 64 * 1024,
        snap_length: 1500,
    };
    let shared = State::try_new(cache_options(1, 3600)).unwrap();
    let [first, second, third] = [1, 2, 3].map(|index| MacAddress([2, 0, 0, 0, 0, index]));
    let single = shared.single_attempt(bounds).unwrap();
    assert_eq!(single.max_attempts(), 1);
    single.remember(first, cache_key(1)).unwrap();
    assert_eq!(shared.cached(&neighbor(1)).unwrap(), Some(first));

    let pinned = shared.for_operation(2);
    pinned.remember(second, cache_key(2)).unwrap();
    let pinned_single = pinned.single_attempt(bounds).unwrap();
    pinned_single.remember(third, cache_key(3)).unwrap();
    assert_eq!(shared.cached(&neighbor(2)).unwrap(), None);
    assert_eq!(pinned_single.cached(&neighbor(2)).unwrap(), Some(second));
}

#[test]
fn active_resolver_honors_injected_virtual_clock_for_attempt_expiry() {
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Clone)]
    struct SteppingClock {
        base: std::time::Instant,
        millis: Arc<AtomicU64>,
    }

    impl Clock for SteppingClock {
        type Error = std::convert::Infallible;

        fn now(&self) -> std::time::Instant {
            self.base + Duration::from_millis(self.millis.load(Ordering::SeqCst))
        }

        fn wall_now(&self) -> std::time::SystemTime {
            SystemClock.wall_now()
        }

        fn sleep(&self, delay: Duration, _: &Deadline) -> Result<(), Self::Error> {
            self.millis
                .fetch_add(delay.as_millis() as u64, Ordering::SeqCst);
            Ok(())
        }
    }

    struct AdvancingCapture(Arc<AtomicU64>);
    struct AdvancingSession {
        metadata: capture::Metadata,
        millis: Arc<AtomicU64>,
    }

    impl capture::Session for AdvancingSession {
        fn metadata(&self) -> &capture::Metadata {
            &self.metadata
        }
        fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn next_captured_frame(
            &mut self,
            _: &Deadline,
        ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
            self.millis.fetch_add(60, Ordering::SeqCst);
            Ok(None)
        }
        fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn stats(&self) -> capture::Stats {
            capture::Stats::default()
        }
    }

    impl capture::Provider for AdvancingCapture {
        type Capture = AdvancingSession;

        fn arm_capture(
            &self,
            request: &capture::Request,
            _: &Deadline,
        ) -> Result<Self::Capture, packetcraftr_netio::Error> {
            Ok(AdvancingSession {
                metadata: capture::Metadata {
                    interface: request.interface.clone(),
                    link_type: packetcraftr_core::frame::LinkType::ETHERNET,
                    snap_length: request.settings.limits.snap_length,
                    native: Default::default(),
                },
                millis: Arc::clone(&self.0),
            })
        }
    }

    let millis = Arc::new(AtomicU64::new(0));
    let clock = SteppingClock {
        base: SystemClock.now(),
        millis: Arc::clone(&millis),
    };
    let options = Options {
        max_attempts: 1,
        attempt_timeout: Duration::from_millis(50),
        ..Options::default()
    };
    let state = State::try_new(options).unwrap();
    let transmitter = Transmitter(AtomicUsize::new(0));
    let capture = AdvancingCapture(Arc::clone(&millis));
    let time = clock.clone();
    let deadline = Deadline::with_time_source(Duration::from_secs(10), move || time.now());
    let err = state
        .over_with_clock(&transmitter, &capture, &clock)
        .resolve(&neighbor(1), &deadline)
        .unwrap_err();
    assert!(
        matches!(err, Error::NotFound { attempts: 1, .. }),
        "{err:?}"
    );
    assert_eq!(transmitter.0.load(Ordering::SeqCst), 1);
    assert!(millis.load(Ordering::SeqCst) >= 60);
}

#[derive(Clone)]
struct VirtualClock {
    base: Instant,
    nanos: Arc<std::sync::atomic::AtomicU64>,
}

impl VirtualClock {
    fn new() -> Self {
        Self {
            base: SystemClock.now(),
            nanos: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    fn advance(&self, duration: Duration) {
        self.nanos
            .fetch_add(duration.as_nanos() as u64, Ordering::SeqCst);
    }

    fn elapsed(&self) -> Duration {
        Duration::from_nanos(self.nanos.load(Ordering::SeqCst))
    }
}

impl Clock for VirtualClock {
    type Error = std::convert::Infallible;

    fn now(&self) -> Instant {
        self.base + Duration::from_nanos(self.nanos.load(Ordering::SeqCst))
    }

    fn wall_now(&self) -> std::time::SystemTime {
        SystemClock.wall_now()
    }

    fn sleep(&self, delay: Duration, _: &Deadline) -> Result<(), Self::Error> {
        self.advance(delay);
        Ok(())
    }
}

fn arp_reply_frame_at(
    request: &Request,
    responder: MacAddress,
    timestamp: Option<std::time::SystemTime>,
) -> Frame {
    let mut frame = arp_reply_frame(request, responder);
    frame.timestamp = timestamp;
    frame
}

#[test]
fn batched_silent_hosts_use_one_capture_and_bounded_wave_time() {
    struct CountingTx {
        clock: VirtualClock,
        send_times: std::sync::Mutex<Vec<Duration>>,
    }

    impl transmit::Provider for CountingTx {
        fn send(
            &self,
            outbound: transmit::Outbound<'_>,
        ) -> Result<transmit::Report, packetcraftr_netio::Error> {
            self.send_times.lock().unwrap().push(self.clock.elapsed());
            let bytes = match outbound {
                transmit::Outbound::Layer2(frame) => frame.bytes().clone(),
                _ => unreachable!(),
            };
            Ok(transmit::Report::committed(bytes.len(), bytes))
        }
    }

    struct WaitAdvancingSession {
        metadata: capture::Metadata,
        clock: VirtualClock,
    }

    impl capture::Session for WaitAdvancingSession {
        fn metadata(&self) -> &capture::Metadata {
            &self.metadata
        }
        fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn next_captured_frame(
            &mut self,
            deadline: &Deadline,
        ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
            let wait = deadline.limit();
            if !wait.is_zero() {
                self.clock.advance(wait);
            }
            Ok(None)
        }
        fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn stats(&self) -> capture::Stats {
            capture::Stats::default()
        }
    }

    struct CountingCapture {
        clock: VirtualClock,
        armed: AtomicUsize,
    }

    impl capture::Provider for CountingCapture {
        type Capture = WaitAdvancingSession;
        fn arm_capture(
            &self,
            request: &capture::Request,
            _: &Deadline,
        ) -> Result<Self::Capture, packetcraftr_netio::Error> {
            assert_eq!(
                request.settings.limits.overflow_policy,
                capture::OverflowPolicy::Fail
            );
            self.armed.fetch_add(1, Ordering::SeqCst);
            Ok(WaitAdvancingSession {
                metadata: capture::Metadata {
                    interface: request.interface.clone(),
                    link_type: packetcraftr_core::frame::LinkType::ETHERNET,
                    snap_length: request.settings.limits.snap_length,
                    native: Default::default(),
                },
                clock: self.clock.clone(),
            })
        }
    }

    let clock = VirtualClock::new();
    let tx = CountingTx {
        clock: clock.clone(),
        send_times: std::sync::Mutex::new(Vec::new()),
    };
    let capture = CountingCapture {
        clock: clock.clone(),
        armed: AtomicUsize::new(0),
    };
    let items: Vec<BatchItem> = (1_u16..=200)
        .map(|index| BatchItem {
            request: neighbor(index),
            host_budget: None,
        })
        .collect();

    let state = State::try_new(Options {
        max_attempts: 1,
        attempt_timeout: Duration::from_secs(1),
        ..Options::default()
    })
    .unwrap();
    let deadline_clock = clock.clone();
    let deadline =
        Deadline::with_time_source(Duration::from_secs(600), move || deadline_clock.now());
    let resolution = state
        .over_with_clock(&tx, &capture, &clock)
        .resolve_batch(
            &items,
            BatchOptions {
                max_attempts: 2,
                max_in_flight: 64,
                probes_per_second: None,
            },
            &deadline,
        )
        .unwrap();

    assert_eq!(capture.armed.load(Ordering::SeqCst), 1);
    assert_eq!(resolution.outcomes.len(), 200);
    assert_eq!(resolution.stats.packets_attempted, 400);
    assert!(
        resolution
            .outcomes
            .iter()
            .all(|outcome| matches!(outcome, BatchOutcome::Silent { attempts: 2, .. }))
    );

    // 200 targets with max_in_flight=64 -> ceil(200/64) = 4 waves per round * 2 rounds * 1s = 8s.
    // Sequential resolution would take 400s and fail this regression check.
    assert_eq!(clock.elapsed(), Duration::from_secs(8));
    assert!(resolution.stats.elapsed < Duration::from_secs(15));

    let send_times = tx.send_times.lock().unwrap();
    assert_eq!(send_times.len(), 400);
    for window in send_times.windows(65) {
        assert!(
            window[64] >= window[0] + Duration::from_secs(1),
            "more than 64 frames were in flight simultaneously"
        );
    }
}

#[test]
fn batched_resolution_paces_sends_and_honors_freshness_cache_and_host_deadline() {
    use std::collections::VecDeque;

    struct RecordingTx {
        clock: VirtualClock,
        send_times: std::sync::Mutex<Vec<Duration>>,
        sends_by_target: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, u32>>,
    }

    impl transmit::Provider for RecordingTx {
        fn send(
            &self,
            outbound: transmit::Outbound<'_>,
        ) -> Result<transmit::Report, packetcraftr_netio::Error> {
            let now = self.clock.elapsed();
            self.send_times.lock().unwrap().push(now);
            let bytes = match outbound {
                transmit::Outbound::Layer2(frame) => frame.bytes().clone(),
                _ => unreachable!(),
            };
            // Extract ARP target IPv4 (offset 38..42 in untagged Ethernet+ARP).
            let target_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                bytes[38], bytes[39], bytes[40], bytes[41],
            ));
            *self
                .sends_by_target
                .lock()
                .unwrap()
                .entry(target_ip)
                .or_default() += 1;
            Ok(transmit::Report::committed(bytes.len(), bytes))
        }
    }

    struct ScriptedSession {
        metadata: capture::Metadata,
        clock: VirtualClock,
        queued: VecDeque<(Duration, capture::Captured)>,
    }

    impl capture::Session for ScriptedSession {
        fn metadata(&self) -> &capture::Metadata {
            &self.metadata
        }
        fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn next_captured_frame(
            &mut self,
            deadline: &Deadline,
        ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
            let now = self.clock.elapsed();
            let limit = deadline.limit();
            if let Some((deliver_at, _)) = self.queued.front()
                && *deliver_at <= now + limit
            {
                let (deliver_at, frame) = self.queued.pop_front().unwrap();
                if deliver_at > now {
                    self.clock.advance(deliver_at - now);
                }
                return Ok(Some(frame));
            }
            if !limit.is_zero() {
                self.clock.advance(limit);
            }
            Ok(None)
        }
        fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn stats(&self) -> capture::Stats {
            capture::Stats::default()
        }
    }

    struct ScriptedCapture {
        session: std::sync::Mutex<Option<ScriptedSession>>,
    }

    impl capture::Provider for ScriptedCapture {
        type Capture = ScriptedSession;
        fn arm_capture(
            &self,
            _: &capture::Request,
            _: &Deadline,
        ) -> Result<Self::Capture, packetcraftr_netio::Error> {
            Ok(self.session.lock().unwrap().take().unwrap())
        }
    }

    let clock = VirtualClock::new();
    let req1 = neighbor(1);
    let req2 = neighbor(2);
    let req3 = neighbor(3);
    let req4 = neighbor(4);
    let mac1 = MacAddress([2, 0, 0, 0, 0, 0x11]);
    let mac2 = MacAddress([2, 0, 0, 0, 0, 0x22]);
    let observed1 = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_001);
    let observed2 = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_002);

    let mut queued = VecDeque::new();
    // Stale reply for req1 (received_at before freshness_marker) must be ignored.
    queued.push_back((
        Duration::from_millis(5),
        capture::Captured::new(
            arp_reply_frame_at(&req1, MacAddress([2, 0, 0, 0, 0, 0x99]), Some(observed1)),
            Some(clock.base.checked_sub(Duration::from_secs(1)).unwrap()),
        ),
    ));
    // Valid reply for req1 on attempt 1 at t=15ms.
    queued.push_back((
        Duration::from_millis(15),
        capture::Captured::new(
            arp_reply_frame_at(&req1, mac1, Some(observed1)),
            Some(clock.base + Duration::from_millis(15)),
        ),
    ));
    // Late reply for req3 (received_at after attempt 1 deadline of 220ms) must be ignored.
    queued.push_back((
        Duration::from_millis(25),
        capture::Captured::new(
            arp_reply_frame_at(&req3, MacAddress([2, 0, 0, 0, 0, 0x88]), None),
            Some(clock.base + Duration::from_secs(5)),
        ),
    ));
    // Valid reply for req2 on attempt 2 (sent after round 1 expires around 220ms).
    queued.push_back((
        Duration::from_millis(260),
        capture::Captured::new(
            arp_reply_frame_at(&req2, mac2, Some(observed2)),
            Some(clock.base + Duration::from_millis(260)),
        ),
    ));

    let capture = ScriptedCapture {
        session: std::sync::Mutex::new(Some(ScriptedSession {
            metadata: capture::Metadata {
                interface: req1.interface.clone(),
                link_type: req1.link_type,
                snap_length: 1500,
                native: Default::default(),
            },
            clock: clock.clone(),
            queued,
        })),
    };
    let tx = RecordingTx {
        clock: clock.clone(),
        send_times: std::sync::Mutex::new(Vec::new()),
        sends_by_target: std::sync::Mutex::new(Default::default()),
    };

    let items = vec![
        BatchItem {
            request: req1.clone(),
            host_budget: None,
        },
        BatchItem {
            request: req2.clone(),
            host_budget: None,
        },
        BatchItem {
            request: req3.clone(),
            host_budget: None,
        },
        BatchItem {
            request: req4.clone(),
            // Expires after 80ms (during round 1), so req4 is excluded from round 2.
            host_budget: Some(HostBudget::deadline(
                clock.now() + Duration::from_millis(80),
            )),
        },
    ];

    let state = State::try_new(Options {
        max_attempts: 1,
        attempt_timeout: Duration::from_millis(200),
        ..Options::default()
    })
    .unwrap();
    let deadline_clock = clock.clone();
    let deadline =
        Deadline::with_time_source(Duration::from_secs(10), move || deadline_clock.now());
    let resolution = state
        .over_with_clock(&tx, &capture, &clock)
        .resolve_batch(
            &items,
            BatchOptions {
                max_attempts: 2,
                max_in_flight: 4,
                probes_per_second: Some(100), // 10ms per frame
            },
            &deadline,
        )
        .unwrap();

    assert!(matches!(
        resolution.outcomes[0],
        BatchOutcome::Resolved {
            mac_address,
            attempts: 1,
            cache_hit: false,
            observed_at,
            resolved_at,
            ..
        } if mac_address == mac1
            && observed_at == Some(observed1)
            && resolved_at == clock.base + Duration::from_millis(15)
    ));
    assert_eq!(state.cached_with_clock(&req1, &clock).unwrap(), Some(mac1));

    assert!(matches!(
        resolution.outcomes[1],
        BatchOutcome::Resolved {
            mac_address,
            attempts: 2,
            cache_hit: false,
            observed_at,
            resolved_at,
            ..
        } if mac_address == mac2
            && observed_at == Some(observed2)
            && resolved_at == clock.base + Duration::from_millis(260)
    ));
    assert_eq!(state.cached_with_clock(&req2, &clock).unwrap(), Some(mac2));

    assert!(matches!(
        resolution.outcomes[2],
        BatchOutcome::Silent { attempts: 2, .. }
    ));

    assert!(matches!(
        resolution.outcomes[3],
        BatchOutcome::HostExpired {
            completed_attempts: 0,
            ..
        }
    ));

    let sends_by_target = tx.sends_by_target.lock().unwrap();
    assert_eq!(sends_by_target.get(&req1.target), Some(&1));
    assert_eq!(sends_by_target.get(&req2.target), Some(&2));
    assert_eq!(sends_by_target.get(&req3.target), Some(&2));
    assert_eq!(sends_by_target.get(&req4.target), Some(&1));

    let send_times = tx.send_times.lock().unwrap();
    assert_eq!(send_times.len(), 6);
    for pair in send_times.windows(2) {
        assert!(
            pair[1] >= pair[0] + Duration::from_millis(10),
            "pacing violated: {:?} -> {:?}",
            pair[0],
            pair[1]
        );
    }
}

#[test]
fn batched_resolution_fails_on_capture_overflow() {
    struct OverflowSession {
        metadata: capture::Metadata,
    }

    impl capture::Session for OverflowSession {
        fn metadata(&self) -> &capture::Metadata {
            &self.metadata
        }
        fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn next_captured_frame(
            &mut self,
            _: &Deadline,
        ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
            Ok(None)
        }
        fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn stats(&self) -> capture::Stats {
            capture::Stats {
                dropped_frames: 1,
                overflow_events: 1,
                ..capture::Stats::default()
            }
        }
    }

    struct OverflowCapture;

    impl capture::Provider for OverflowCapture {
        type Capture = OverflowSession;
        fn arm_capture(
            &self,
            request: &capture::Request,
            _: &Deadline,
        ) -> Result<Self::Capture, packetcraftr_netio::Error> {
            assert_eq!(
                request.settings.limits.overflow_policy,
                capture::OverflowPolicy::Fail
            );
            Ok(OverflowSession {
                metadata: capture::Metadata {
                    interface: request.interface.clone(),
                    link_type: packetcraftr_core::frame::LinkType::ETHERNET,
                    snap_length: request.settings.limits.snap_length,
                    native: Default::default(),
                },
            })
        }
    }

    let items = vec![
        BatchItem {
            request: neighbor(1),
            host_budget: None,
        },
        BatchItem {
            request: neighbor(2),
            host_budget: None,
        },
    ];
    let transmitter = Transmitter(AtomicUsize::new(0));
    let state = State::default();
    let error = state
        .over(&transmitter, &OverflowCapture)
        .resolve_batch(
            &items,
            BatchOptions {
                max_attempts: 1,
                max_in_flight: 4,
                probes_per_second: None,
            },
            &Deadline::new(Duration::from_secs(1)),
        )
        .unwrap_err();
    assert!(
        matches!(
            *error.source,
            Error::Io {
                operation: "checking capture completeness",
                ..
            }
        ),
        "expected capture evidence loss error, got {error:?}"
    );
}

#[test]
fn batched_resolution_drains_prompt_replies_before_the_next_burst() {
    const QUEUE_FRAMES: usize = 16;

    #[derive(Default)]
    struct Lan {
        queued: std::collections::VecDeque<capture::Captured>,
        overflowed: bool,
    }

    struct AnsweringTx(Arc<std::sync::Mutex<Lan>>);

    impl transmit::Provider for AnsweringTx {
        fn send(
            &self,
            outbound: transmit::Outbound<'_>,
        ) -> Result<transmit::Report, packetcraftr_netio::Error> {
            let bytes = outbound.bytes().clone();
            let report = transmit::Report::committed(bytes.len(), bytes.clone());
            let index = u16::from_be_bytes([bytes[40], bytes[41]]);
            let reply = arp_reply_frame(&neighbor(index), MacAddress([2, 0, 0, 0, 0x10, 0]));
            let mut lan = self.0.lock().unwrap();
            if lan.queued.len() == QUEUE_FRAMES {
                lan.overflowed = true;
            } else {
                lan.queued
                    .push_back(capture::Captured::new(reply, Some(Instant::now())));
            }
            Ok(report)
        }
    }

    struct BoundedSession {
        metadata: capture::Metadata,
        lan: Arc<std::sync::Mutex<Lan>>,
    }

    impl capture::Session for BoundedSession {
        fn metadata(&self) -> &capture::Metadata {
            &self.metadata
        }
        fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn next_captured_frame(
            &mut self,
            _: &Deadline,
        ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
            let mut lan = self.lan.lock().unwrap();
            if lan.overflowed {
                return Err(packetcraftr_netio::Error::CaptureQueueOverflow {
                    dropped_frames: 1,
                    dropped_bytes: 60,
                    overflow_events: 1,
                });
            }
            Ok(lan.queued.pop_front())
        }
        fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn stats(&self) -> capture::Stats {
            capture::Stats::default()
        }
    }

    struct BoundedCapture(Arc<std::sync::Mutex<Lan>>);

    impl capture::Provider for BoundedCapture {
        type Capture = BoundedSession;
        fn arm_capture(
            &self,
            request: &capture::Request,
            _: &Deadline,
        ) -> Result<Self::Capture, packetcraftr_netio::Error> {
            Ok(BoundedSession {
                metadata: capture::Metadata {
                    interface: request.interface.clone(),
                    link_type: packetcraftr_core::frame::LinkType::ETHERNET,
                    snap_length: request.settings.limits.snap_length,
                    native: Default::default(),
                },
                lan: Arc::clone(&self.0),
            })
        }
    }

    let lan = Arc::new(std::sync::Mutex::new(Lan::default()));
    let items: Vec<BatchItem> = (1_u16..=64)
        .map(|index| BatchItem {
            request: neighbor(index),
            host_budget: None,
        })
        .collect();
    let resolution = State::default()
        .over(
            &AnsweringTx(Arc::clone(&lan)),
            &BoundedCapture(Arc::clone(&lan)),
        )
        .resolve_batch(
            &items,
            BatchOptions {
                max_attempts: 1,
                max_in_flight: 64,
                probes_per_second: None,
            },
            &Deadline::new(Duration::from_secs(5)),
        )
        .unwrap();

    assert_eq!(resolution.stats.packets_attempted, 64);
    assert!(
        resolution
            .outcomes
            .iter()
            .all(|outcome| matches!(outcome, BatchOutcome::Resolved { attempts: 1, .. }))
    );
}

#[test]
fn batched_resolution_caps_in_flight_to_capture_queue_for_delayed_replies() {
    const QUEUE_FRAMES: usize = 16;
    const REPLY_DELAY: Duration = Duration::from_millis(5);

    #[derive(Default)]
    struct DelayedLan {
        scheduled: std::collections::VecDeque<(Duration, capture::Captured)>,
        queued: std::collections::VecDeque<capture::Captured>,
        overflowed: bool,
    }

    impl DelayedLan {
        fn deliver_due(&mut self, now: Duration) {
            while let Some((deliver_at, _)) = self.scheduled.front() {
                if *deliver_at > now {
                    break;
                }
                let (_, frame) = self.scheduled.pop_front().unwrap();
                if self.queued.len() == QUEUE_FRAMES {
                    self.overflowed = true;
                } else {
                    self.queued.push_back(frame);
                }
            }
        }
    }

    struct DelayedAnsweringTx {
        clock: VirtualClock,
        lan: Arc<std::sync::Mutex<DelayedLan>>,
    }

    impl transmit::Provider for DelayedAnsweringTx {
        fn send(
            &self,
            outbound: transmit::Outbound<'_>,
        ) -> Result<transmit::Report, packetcraftr_netio::Error> {
            let bytes = outbound.bytes().clone();
            let report = transmit::Report::committed(bytes.len(), bytes.clone());
            let index = u16::from_be_bytes([bytes[40], bytes[41]]);
            let reply = arp_reply_frame(&neighbor(index), MacAddress([2, 0, 0, 0, 0x20, 0]));
            let deliver_at = self.clock.elapsed() + REPLY_DELAY;
            let received_at =
                (self.clock.base + deliver_at).max(report.timing().freshness_marker().monotonic());
            self.lan
                .lock()
                .unwrap()
                .scheduled
                .push_back((deliver_at, capture::Captured::new(reply, Some(received_at))));
            Ok(report)
        }
    }

    struct DelayedBoundedSession {
        metadata: capture::Metadata,
        clock: VirtualClock,
        lan: Arc<std::sync::Mutex<DelayedLan>>,
    }

    impl capture::Session for DelayedBoundedSession {
        fn metadata(&self) -> &capture::Metadata {
            &self.metadata
        }
        fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn next_captured_frame(
            &mut self,
            deadline: &Deadline,
        ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
            let mut lan = self.lan.lock().unwrap();
            let now = self.clock.elapsed();
            lan.deliver_due(now);
            if lan.overflowed {
                return Err(packetcraftr_netio::Error::CaptureQueueOverflow {
                    dropped_frames: 1,
                    dropped_bytes: 60,
                    overflow_events: 1,
                });
            }
            if let Some(frame) = lan.queued.pop_front() {
                return Ok(Some(frame));
            }
            let limit = deadline.limit();
            if limit.is_zero() {
                return Ok(None);
            }
            if let Some(deliver_at) = lan.scheduled.front().map(|(deliver_at, _)| *deliver_at)
                && deliver_at <= now + limit
            {
                if deliver_at > now {
                    self.clock.advance(deliver_at - now);
                }
                lan.deliver_due(deliver_at);
                if lan.overflowed {
                    return Err(packetcraftr_netio::Error::CaptureQueueOverflow {
                        dropped_frames: 1,
                        dropped_bytes: 60,
                        overflow_events: 1,
                    });
                }
                return Ok(lan.queued.pop_front());
            }
            self.clock.advance(limit);
            Ok(None)
        }
        fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn stats(&self) -> capture::Stats {
            capture::Stats::default()
        }
    }

    struct DelayedBoundedCapture {
        clock: VirtualClock,
        lan: Arc<std::sync::Mutex<DelayedLan>>,
    }

    impl capture::Provider for DelayedBoundedCapture {
        type Capture = DelayedBoundedSession;
        fn arm_capture(
            &self,
            request: &capture::Request,
            _: &Deadline,
        ) -> Result<Self::Capture, packetcraftr_netio::Error> {
            assert_eq!(request.settings.limits.max_frames, QUEUE_FRAMES);
            Ok(DelayedBoundedSession {
                metadata: capture::Metadata {
                    interface: request.interface.clone(),
                    link_type: packetcraftr_core::frame::LinkType::ETHERNET,
                    snap_length: request.settings.limits.snap_length,
                    native: Default::default(),
                },
                clock: self.clock.clone(),
                lan: Arc::clone(&self.lan),
            })
        }
    }

    let clock = VirtualClock::new();
    let lan = Arc::new(std::sync::Mutex::new(DelayedLan::default()));
    let items: Vec<BatchItem> = (1_u16..=64)
        .map(|index| BatchItem {
            request: neighbor(index),
            host_budget: None,
        })
        .collect();
    let state = State::try_new(Options {
        max_capture_queue_frames: QUEUE_FRAMES,
        ..Options::default()
    })
    .unwrap();
    let deadline_clock = clock.clone();
    let deadline = Deadline::with_time_source(Duration::from_secs(5), move || deadline_clock.now());
    let resolution = state
        .over_with_clock(
            &DelayedAnsweringTx {
                clock: clock.clone(),
                lan: Arc::clone(&lan),
            },
            &DelayedBoundedCapture {
                clock: clock.clone(),
                lan: Arc::clone(&lan),
            },
            &clock,
        )
        .resolve_batch(
            &items,
            BatchOptions {
                max_attempts: 1,
                max_in_flight: 64,
                probes_per_second: None,
            },
            &deadline,
        )
        .unwrap();

    assert_eq!(resolution.stats.packets_attempted, 64);
    assert!(
        resolution
            .outcomes
            .iter()
            .all(|outcome| matches!(outcome, BatchOutcome::Resolved { attempts: 1, .. }))
    );
    assert_eq!(clock.elapsed(), REPLY_DELAY * 4);
}

#[test]
fn batched_resolution_retains_unrelated_frames_as_evidence() {
    struct EvidenceSession {
        metadata: capture::Metadata,
        frames: std::collections::VecDeque<capture::Captured>,
        received: u64,
    }

    impl capture::Session for EvidenceSession {
        fn metadata(&self) -> &capture::Metadata {
            &self.metadata
        }
        fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn next_captured_frame(
            &mut self,
            _: &Deadline,
        ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
            let next = self.frames.pop_front();
            if next.is_some() {
                self.received += 1;
            }
            Ok(next)
        }
        fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn stats(&self) -> capture::Stats {
            capture::Stats {
                received_frames: self.received,
                ..capture::Stats::default()
            }
        }
    }

    struct EvidenceCapture {
        frames: Vec<capture::Captured>,
    }

    impl capture::Provider for EvidenceCapture {
        type Capture = EvidenceSession;
        fn arm_capture(
            &self,
            request: &capture::Request,
            _: &Deadline,
        ) -> Result<Self::Capture, packetcraftr_netio::Error> {
            Ok(EvidenceSession {
                metadata: capture::Metadata {
                    interface: request.interface.clone(),
                    link_type: packetcraftr_core::frame::LinkType::ETHERNET,
                    snap_length: request.settings.limits.snap_length,
                    native: Default::default(),
                },
                frames: self.frames.clone().into(),
                received: 0,
            })
        }
    }

    let req = neighbor(1);
    let malformed = Frame::new(
        None,
        packetcraftr_core::frame::LinkType::ETHERNET,
        Bytes::from_static(&[0xff; 14]),
    )
    .unwrap();
    let other_reply = arp_reply_frame(&neighbor(99), MacAddress([2, 0, 0, 0, 0, 0x99]));
    let frames = vec![
        capture::Captured::new(malformed.clone(), Some(Instant::now())),
        capture::Captured::new(other_reply.clone(), Some(Instant::now())),
    ];
    let items = vec![BatchItem {
        request: req,
        host_budget: None,
    }];

    let transmitter = Transmitter(AtomicUsize::new(0));
    let resolution = State::default()
        .over(
            &transmitter,
            &EvidenceCapture {
                frames: frames.clone(),
            },
        )
        .resolve_batch(
            &items,
            BatchOptions {
                max_attempts: 1,
                max_in_flight: 1,
                probes_per_second: None,
            },
            &Deadline::new(Duration::from_secs(1)),
        )
        .unwrap();

    assert!(matches!(
        resolution.outcomes[0],
        BatchOutcome::Silent { attempts: 1, .. }
    ));
    assert_eq!(resolution.captured.len(), 2);
    assert_eq!(resolution.captured[0].bytes(), malformed.bytes());
    assert_eq!(resolution.captured[1].bytes(), other_reply.bytes());
    assert!(!resolution.evidence_truncated);
    assert_eq!(resolution.stats.capture.received_frames, 2);

    let truncated_state = State::try_new(Options {
        max_capture_queue_frames: 1,
        ..Options::default()
    })
    .unwrap();
    let truncated = truncated_state
        .over(&transmitter, &EvidenceCapture { frames })
        .resolve_batch(
            &items,
            BatchOptions {
                max_attempts: 1,
                max_in_flight: 1,
                probes_per_second: None,
            },
            &Deadline::new(Duration::from_secs(1)),
        )
        .unwrap();
    assert_eq!(truncated.captured.len(), 1);
    assert!(truncated.evidence_truncated);
    assert_eq!(truncated.stats.capture.received_frames, 2);
}

#[test]
fn batched_resolution_starts_each_queued_host_budget_on_first_send() {
    struct AdvancingSilentSession {
        metadata: capture::Metadata,
        clock: VirtualClock,
    }

    impl capture::Session for AdvancingSilentSession {
        fn metadata(&self) -> &capture::Metadata {
            &self.metadata
        }
        fn wait_ready(&mut self, _: &Deadline) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn next_captured_frame(
            &mut self,
            deadline: &Deadline,
        ) -> Result<Option<capture::Captured>, packetcraftr_netio::Error> {
            let limit = deadline.limit();
            if !limit.is_zero() {
                self.clock.advance(limit);
            }
            Ok(None)
        }
        fn shutdown(&mut self) -> Result<(), packetcraftr_netio::Error> {
            Ok(())
        }
        fn stats(&self) -> capture::Stats {
            capture::Stats::default()
        }
    }

    struct AdvancingSilentCapture {
        clock: VirtualClock,
    }

    impl capture::Provider for AdvancingSilentCapture {
        type Capture = AdvancingSilentSession;
        fn arm_capture(
            &self,
            request: &capture::Request,
            _: &Deadline,
        ) -> Result<Self::Capture, packetcraftr_netio::Error> {
            Ok(AdvancingSilentSession {
                metadata: capture::Metadata {
                    interface: request.interface.clone(),
                    link_type: packetcraftr_core::frame::LinkType::ETHERNET,
                    snap_length: request.settings.limits.snap_length,
                    native: Default::default(),
                },
                clock: self.clock.clone(),
            })
        }
    }

    let clock = VirtualClock::new();
    let host_timeout = Duration::from_millis(80);
    let items = vec![
        BatchItem {
            request: neighbor(1),
            host_budget: Some(HostBudget::start_on_send(host_timeout)),
        },
        BatchItem {
            request: neighbor(2),
            host_budget: Some(HostBudget::start_on_send(host_timeout)),
        },
        BatchItem {
            request: neighbor(3),
            host_budget: Some(HostBudget::start_on_send(host_timeout)),
        },
        BatchItem {
            request: neighbor(4),
            host_budget: Some(HostBudget::deadline(clock.base + host_timeout)),
        },
    ];

    let state = State::try_new(Options {
        max_attempts: 1,
        attempt_timeout: Duration::from_millis(50),
        ..Options::default()
    })
    .unwrap();
    let transmitter = Transmitter(AtomicUsize::new(0));
    let capture = AdvancingSilentCapture {
        clock: clock.clone(),
    };
    let deadline_clock = clock.clone();
    let deadline = Deadline::with_time_source(Duration::from_secs(5), move || deadline_clock.now());
    let resolution = state
        .over_with_clock(&transmitter, &capture, &clock)
        .resolve_batch(
            &items,
            BatchOptions {
                max_attempts: 1,
                max_in_flight: 1,
                probes_per_second: None,
            },
            &deadline,
        )
        .unwrap();

    assert_eq!(transmitter.0.load(Ordering::SeqCst), 3);
    assert!(matches!(
        resolution.outcomes[0],
        BatchOutcome::Silent {
            attempts: 1,
            started_at: Some(started),
            ..
        } if started == clock.base
    ));
    assert!(matches!(
        resolution.outcomes[1],
        BatchOutcome::Silent {
            attempts: 1,
            started_at: Some(started),
            ..
        } if started == clock.base + Duration::from_millis(50)
    ));
    assert!(matches!(
        resolution.outcomes[2],
        BatchOutcome::Silent {
            attempts: 1,
            started_at: Some(started),
            ..
        } if started == clock.base + Duration::from_millis(100)
    ));
    assert!(matches!(
        resolution.outcomes[3],
        BatchOutcome::HostExpired {
            completed_attempts: 0,
            started_at: None,
        }
    ));
}
