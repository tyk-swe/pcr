// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::clock::{Clock, SystemClock};
use crate::engine::operation::SpendLedger;
use crate::probe;
use crate::scan::adaptive::Adaptive as AdaptiveConfig;
use crate::scan::connect::Outcome;
use crate::target::{Authorized, SelectedAddress, Target};
use packetcraftr_core::budget::{Cancellation, Deadline, POLL_INTERVAL};
use packetcraftr_core::error::BoundaryError;
use std::convert::Infallible;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant, SystemTime};

#[derive(Default)]
struct AllowAll;

impl Authorizer for AllowAll {
    fn authorize_operation(&mut self, _: Operation<'_>) -> Result<(), BoundaryError> {
        Ok(())
    }
}

impl ResolveTarget for AllowAll {
    fn resolve_and_authorize(
        &mut self,
        target: &Target,
        _: &Deadline,
    ) -> Result<Authorized, BoundaryError> {
        let Target::Address(address) = target else {
            unreachable!("test authorizer only receives address targets")
        };
        Ok(Authorized {
            declared: target.clone(),
            selected: vec![SelectedAddress::new(*address)],
        })
    }
}

#[derive(Clone, Default)]
struct CountingRealtimeClock {
    now_calls: Arc<AtomicUsize>,
    sleep_calls: Arc<AtomicUsize>,
}

impl Clock for CountingRealtimeClock {
    type Error = Infallible;

    fn now(&self) -> Instant {
        self.now_calls.fetch_add(1, Ordering::Relaxed);
        SystemClock.now()
    }

    fn wall_now(&self) -> SystemTime {
        SystemClock.wall_now()
    }

    fn sleep(&self, delay: Duration, deadline: &Deadline) -> Result<(), Self::Error> {
        self.sleep_calls.fetch_add(1, Ordering::Relaxed);
        SystemClock.sleep(delay, deadline)
    }

    fn is_realtime(&self) -> bool {
        true
    }
}

#[derive(Clone)]
struct VirtualClock {
    state: Arc<Mutex<(Instant, SystemTime, Vec<Duration>)>>,
}

impl VirtualClock {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new((
                SystemClock.now(),
                SystemClock.wall_now(),
                Vec::new(),
            ))),
        }
    }

    fn sleeps(&self) -> Vec<Duration> {
        self.state.lock().unwrap().2.clone()
    }
}

impl Clock for VirtualClock {
    type Error = Infallible;

    fn now(&self) -> Instant {
        self.state.lock().unwrap().0
    }

    fn wall_now(&self) -> SystemTime {
        self.state.lock().unwrap().1
    }

    fn sleep(&self, delay: Duration, _: &Deadline) -> Result<(), Self::Error> {
        let mut guard = self.state.lock().unwrap();
        guard.0 += delay;
        guard.1 += delay;
        guard.2.push(delay);
        Ok(())
    }
}

struct SilentProvider;

impl tcp::Provider for SilentProvider {
    type Stream = std::net::TcpStream;

    fn connect(&self, _: SocketAddr, deadline: &Deadline) -> Result<Self::Stream, tcp::Error> {
        while let Ok(remaining) = deadline.live_remaining() {
            std::thread::sleep(remaining.min(POLL_INTERVAL));
        }
        Err(tcp::Error::DeadlineExceeded)
    }
}

struct DummyStream(SocketAddr);
impl io::Read for DummyStream {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}
impl io::Write for DummyStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl tcp::Stream for DummyStream {
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.0)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:41000".parse().unwrap())
    }
    fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
    fn set_write_timeout(&self, _: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

struct HeldFirstProvider {
    first_port: u16,
    entered: mpsc::Sender<()>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
}

impl tcp::Provider for HeldFirstProvider {
    type Stream = DummyStream;

    fn connect(&self, endpoint: SocketAddr, _: &Deadline) -> Result<Self::Stream, tcp::Error> {
        if endpoint.port() == self.first_port {
            let _ = self.entered.send(());
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            return Err(tcp::Error::DeadlineExceeded);
        }
        Ok(DummyStream(endpoint))
    }
}

struct InstantOkProvider;

impl tcp::Provider for InstantOkProvider {
    type Stream = DummyStream;

    fn connect(&self, endpoint: SocketAddr, _: &Deadline) -> Result<Self::Stream, tcp::Error> {
        Ok(DummyStream(endpoint))
    }
}

fn scan_request(
    target: &str,
    ports: &[u16],
    timeout: Duration,
    max_in_flight: usize,
    adaptive: Option<AdaptiveConfig>,
) -> Request {
    Request {
        tcp_scan: Default::default(),
        sctp_scan: Default::default(),
        target_sources: Vec::new(),
        max_in_flight,
        targets: target.parse::<Target>().unwrap().into(),
        udp_payload: Default::default(),
        udp_profiles: Default::default(),
        address_family: crate::target::Family::Any,
        endpoints: ports
            .iter()
            .map(|&port| probe::Endpoint::Tcp { port })
            .collect(),
        discovery: super::super::super::discovery::Options::default(),
        attempts: 1,
        adaptive,
        timeout,
        probes_per_second: None,
        limits: Default::default(),
        route: Default::default(),
        collection: Default::default(),
    }
}

#[test]
fn silent_endpoints_do_not_poll_at_1ms_in_fixed_or_adaptive_modes() {
    let timeout = Duration::from_millis(300);
    let adaptive_config = AdaptiveConfig {
        min_timeout: Duration::from_millis(50),
        max_timeout: Duration::from_secs(2),
        min_window: 1,
        initial_window: 2,
        host_timeout: Duration::from_secs(5),
        retry_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_secs(1),
    };
    for adaptive in [None, Some(adaptive_config)] {
        let request = scan_request("192.0.2.1", &[80, 443], timeout, 2, adaptive);
        let clock = CountingRealtimeClock::default();
        let mut authorizer = AllowAll;
        let provider = Arc::new(SilentProvider);
        let mut deadline = Deadline::new(Duration::from_secs(5));
        let mut probes = Vec::new();
        let report = run(
            Context {
                request: &request,
                authorizer: &mut authorizer,
                provider: &provider,
                clock: &clock,
                deadline: &mut deadline,
                started: clock.now(),
                spend: SpendLedger::default(),
            },
            |probe, _| {
                probes.push(probe);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(probes.len(), 2);
        assert_eq!(report.stats.connections_scheduled, 2);
        // With a 1ms polling cap over 300ms, `clock.now()` would be called >= 300 times.
        // With deadline-aware ConnectBudget waiting, coordinator iterations stay tiny.
        let calls = clock.now_calls.load(Ordering::Relaxed);
        assert!(
            calls < 60,
            "expected far fewer coordinator clock reads than 1ms polling (adaptive={:?}), got {calls}",
            adaptive.is_some()
        );
    }
}

#[test]
fn fast_local_listener_completes_without_1ms_tick_jitter() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept_count = 16usize;
    let server = std::thread::spawn(move || {
        for _ in 0..accept_count {
            let _ = listener.accept();
        }
    });

    let mut request = scan_request("127.0.0.1", &[port], Duration::from_secs(2), 1, None);
    request.attempts = accept_count as u32;
    let clock = CountingRealtimeClock::default();
    let mut authorizer = AllowAll;
    let provider = Arc::new(tcp::SystemProvider);
    let mut deadline = Deadline::new(Duration::from_secs(5));
    let mut probes = Vec::new();
    let wall_start = SystemClock.now();
    let report = run(
        Context {
            request: &request,
            authorizer: &mut authorizer,
            provider: &provider,
            clock: &clock,
            deadline: &mut deadline,
            started: clock.now(),
            spend: SpendLedger::default(),
        },
        |probe, _| {
            probes.push(probe);
            Ok(())
        },
    )
    .unwrap();
    let wall_elapsed = wall_start.elapsed();
    server.join().unwrap();

    assert_eq!(probes.len(), accept_count);
    assert_eq!(report.stats.connections_succeeded, accept_count as u64);
    for probe in &probes {
        assert_eq!(probe.outcome, Outcome::Connected);
        assert!(probe.attempted);
        assert!(probe.finished_at.is_some());
        assert!(probe.local.is_some());
    }
    // Sequential 1ms polling would take >= 16ms; event-driven wakeups finish in a few ms.
    assert!(
        wall_elapsed < Duration::from_millis(500),
        "fast local connects took unexpectedly long: {wall_elapsed:?}"
    );
}

#[test]
fn cancelled_deadline_interrupts_blocked_scan_within_poll_slice() {
    let cancellation = Cancellation::default();
    let request = scan_request("192.0.2.1", &[80], Duration::from_secs(5), 1, None);
    let clock = CountingRealtimeClock::default();
    let mut authorizer = AllowAll;
    let provider = Arc::new(SilentProvider);
    let mut deadline =
        Deadline::new(Duration::from_secs(10)).with_cancellation(Some(cancellation.clone()));
    let trigger = cancellation.clone();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        trigger.cancel();
    });
    let started = SystemClock.now();
    let result = run(
        Context {
            request: &request,
            authorizer: &mut authorizer,
            provider: &provider,
            clock: &clock,
            deadline: &mut deadline,
            started: clock.now(),
            spend: SpendLedger::default(),
        },
        |_, _| Ok(()),
    );
    let elapsed = started.elapsed();
    canceller.join().unwrap();
    assert!(matches!(result, Err(Error::Cancelled(_))));
    assert!(
        elapsed < Duration::from_millis(500),
        "cancellation took {elapsed:?}, expected within a POLL_INTERVAL slice"
    );
}

#[test]
fn admission_held_wakes_when_retained_worker_drops_lease() {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let provider = Arc::new(HeldFirstProvider {
        first_port: 80,
        entered: entered_tx,
        release: Mutex::new(Some(release_rx)),
    });
    let request = scan_request("192.0.2.1", &[80, 443], Duration::from_millis(40), 1, None);
    let clock = CountingRealtimeClock::default();
    let release_time = Arc::new(Mutex::new(None));
    let release_time_thread = Arc::clone(&release_time);
    let releaser = std::thread::spawn(move || {
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        // Wait past the 40ms probe timeout so the coordinator enters `admission_held`.
        std::thread::sleep(Duration::from_millis(90));
        *release_time_thread.lock().unwrap() = Some(SystemClock.now());
        release_tx.send(()).unwrap();
    });
    let mut authorizer = AllowAll;
    let mut deadline = Deadline::new(Duration::from_secs(5));
    let mut probes = Vec::new();
    run(
        Context {
            request: &request,
            authorizer: &mut authorizer,
            provider: &provider,
            clock: &clock,
            deadline: &mut deadline,
            started: clock.now(),
            spend: SpendLedger::default(),
        },
        |probe, _| {
            probes.push(probe);
            Ok(())
        },
    )
    .unwrap();
    let finished_at = SystemClock.now();
    releaser.join().unwrap();

    assert_eq!(probes.len(), 2);
    assert_eq!(probes[0].outcome, Outcome::DeadlineExpired);
    assert_eq!(probes[1].outcome, Outcome::Connected);
    let released = release_time.lock().unwrap().unwrap();
    let wakeup_latency = finished_at.saturating_duration_since(released);
    assert!(
        wakeup_latency < Duration::from_millis(200),
        "admission_held wakeup took {wakeup_latency:?} after lease drop"
    );
}

#[test]
fn synthetic_clock_advances_via_clock_sleep_without_1ms_cap() {
    let mut request = scan_request("192.0.2.1", &[80, 443], Duration::from_secs(1), 1, None);
    request.probes_per_second = Some(10); // 100ms pacing delay between probes
    let clock = VirtualClock::new();
    let clock_for_deadline = clock.clone();
    let mut deadline =
        Deadline::with_time_source(Duration::from_secs(10), move || clock_for_deadline.now());
    let mut authorizer = AllowAll;
    let provider = Arc::new(InstantOkProvider);
    let mut probes = Vec::new();
    let report = run(
        Context {
            request: &request,
            authorizer: &mut authorizer,
            provider: &provider,
            clock: &clock,
            deadline: &mut deadline,
            started: clock.now(),
            spend: SpendLedger::default(),
        },
        |probe, _| {
            probes.push(probe);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(probes.len(), 2);
    assert_eq!(report.stats.connections_succeeded, 2);
    assert!(report.stats.elapsed >= Duration::from_millis(100));
    // Once no active handle is in flight, the remaining pacing delay is slept in
    // one `clock.sleep` call rather than chopped into 1ms ticks.
    assert!(
        clock
            .sleeps()
            .iter()
            .any(|&delay| delay > Duration::from_millis(1)),
        "expected pacing sleep > 1ms on synthetic clock, got {:?}",
        clock.sleeps()
    );
}
