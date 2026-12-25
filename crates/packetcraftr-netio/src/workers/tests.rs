// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::{Blocked, Pool, SocketPermit, Waited, admission::Admission};
use packetcraftr_core::budget::Deadline;
use std::{
    sync::{Arc, mpsc},
    time::Duration,
};

fn wait<T>(task: super::Task<T>) -> T {
    match task.wait(&Deadline::new(Duration::from_secs(5))) {
        Waited::Finished(Ok(value)) => value,
        _ => panic!("controlled worker did not complete"),
    }
}

fn root_headroom(pool: &Arc<Pool>) -> usize {
    let mut probes = Vec::new();
    while let Ok(probe) = pool.admit() {
        probes.push(probe);
    }
    probes.len()
}

fn connect_headroom(pool: &Arc<Pool>) -> usize {
    let mut probes = Vec::new();
    while let Ok(probe) = pool.admit_connect() {
        probes.push(probe);
    }
    probes.len()
}

#[test]
fn established_data_preserves_control_headroom() {
    let pool = Arc::new(Pool::new(4));
    let mut sockets: Vec<SocketPermit> = Vec::new();
    for _ in 0..3 {
        let permit = pool.admit_connect().unwrap();
        let task = permit.spawn(super::SocketReservation::into_socket).unwrap();
        sockets.push(wait(task));
    }
    assert_eq!(pool.admit_connect().err().unwrap().capacity, 3);

    let control = pool.admit().unwrap();
    assert_eq!(pool.admit().err().unwrap().capacity, 4);
    let task = control.spawn(|| 42).unwrap();
    assert_eq!(wait(task), 42);
    assert_eq!(pool.admit_connect().err().unwrap().capacity, 3);
    assert_eq!(root_headroom(&pool), 1);
    drop(sockets);
    assert_eq!(connect_headroom(&pool), 3);
    assert_eq!(root_headroom(&pool), 4);
}

#[test]
fn socket_transfer_retains_unfinished_execution() {
    let pool = Arc::new(Pool::new(4));
    let permit = pool.admit_connect().unwrap();
    let (published, received) = mpsc::sync_channel(1);
    let (release, held) = mpsc::sync_channel(1);
    let mut task = permit
        .spawn(move |socket| {
            let socket = socket.into_socket();
            published.send(()).unwrap();
            held.recv().unwrap();
            socket
        })
        .unwrap();
    received.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(task.try_take().is_none());
    assert_eq!(root_headroom(&pool), 3);
    assert_eq!(connect_headroom(&pool), 2);
    release.send(()).unwrap();
    let socket = wait(task);
    assert_eq!(root_headroom(&pool), 3);
    assert_eq!(connect_headroom(&pool), 2);
    drop(socket);
    assert_eq!(connect_headroom(&pool), 3);
    assert_eq!(root_headroom(&pool), 4);
}

#[test]
fn cancelled_work_remains_charged_until_completion() {
    let pool = Arc::new(Pool::new(1));
    let permit = pool.admit().unwrap();
    let (release, held) = mpsc::sync_channel(1);
    let task = permit.spawn(move || held.recv().unwrap()).unwrap();
    task.retention_marker().mark_retained();
    task.retention_marker().mark_retained();
    assert_eq!(pool.snapshot().cleanup_retaining_capacity, 1);
    assert_eq!(pool.execution_snapshot().cleanup_retaining_capacity, 1);
    assert!(pool.admit().is_err());
    release.send(()).unwrap();
    wait(task);
    assert!(pool.admit().is_ok());
    assert_eq!(pool.snapshot().cleanup_retaining_capacity, 0);
}

#[test]
fn abandoned_blocking_call_stays_charged_until_the_work_returns() {
    let pool = Arc::new(Pool::new(1));
    let (release, held) = mpsc::sync_channel(1);
    let blocked = pool
        .admit()
        .unwrap()
        .call(&Deadline::new(Duration::from_millis(50)), move || {
            held.recv().unwrap();
        })
        .unwrap();
    assert!(matches!(blocked, Blocked::Pending));
    assert_eq!(pool.snapshot().cleanup_retaining_capacity, 1);
    assert!(pool.admit().is_err());

    release.send(()).unwrap();
    let permit = loop {
        match pool.admit() {
            Ok(permit) => break permit,
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    let finished = permit
        .call(&Deadline::new(Duration::from_secs(5)), || 42)
        .unwrap();
    assert!(matches!(finished, Blocked::Finished(42)));
    assert_eq!(pool.snapshot().cleanup_retaining_capacity, 0);
}

#[test]
fn root_lease_retains_only_admission() {
    let pool = Arc::new(Pool::new(1));
    let permit = pool.admit().unwrap();
    let lease = permit.lease();
    let task = permit.spawn(|| 7).unwrap();

    assert_eq!(wait(task), 7);
    assert!(pool.admit().is_err());

    lease.retention_marker().mark_retained();
    assert_eq!(pool.snapshot().cleanup_retaining_capacity, 1);
    assert_eq!(pool.execution_snapshot().cleanup_retaining_capacity, 0);

    drop(lease);
    assert!(pool.admit().is_ok());
}

#[test]
fn unpromoted_reservations_release_all_charges() {
    let pool = Arc::new(Pool::new(4));
    let assert_released = || {
        assert_eq!(connect_headroom(&pool), 3);
        assert_eq!(root_headroom(&pool), 4);
    };

    let permit = pool.admit_connect().unwrap();
    wait(permit.spawn(|_reservation| ()).unwrap());
    assert_released();

    let permit = pool.admit_connect().unwrap();
    let task = permit
        .spawn(|_reservation| panic!("injected unpromoted connection failure"))
        .unwrap();
    assert!(matches!(
        task.wait(&Deadline::new(Duration::from_secs(5))),
        Waited::Finished(Err(_))
    ));
    assert_released();
}

#[test]
fn rejected_dispatch_drops_captures_before_admission() {
    struct CaptureDrop {
        pool: Arc<Pool>,
        report: mpsc::Sender<(usize, usize)>,
    }

    impl Drop for CaptureDrop {
        fn drop(&mut self) {
            let headroom = root_headroom(&self.pool);
            self.report
                .send((headroom, self.pool.execution_snapshot().active))
                .unwrap();
        }
    }

    let pool = Arc::new(Pool::new(4));
    let (report, observed) = mpsc::channel();
    let capture = CaptureDrop {
        pool: Arc::clone(&pool),
        report,
    };
    let permit = pool.admit_connect().unwrap();
    let caller = std::thread::spawn(move || {
        assert!(
            permit
                .spawn_with_control(&Deadline::new(Duration::ZERO), move |_reservation| {
                    drop(capture);
                    panic!("an expired dispatch must not run")
                })
                .is_err()
        );
    });
    assert_eq!(
        observed.recv_timeout(Duration::from_secs(5)).unwrap(),
        (3, 1)
    );
    caller.join().unwrap();
    assert_eq!(connect_headroom(&pool), 3);
    assert_eq!(root_headroom(&pool), 4);
}

struct NeverConnect;

impl crate::tcp::Provider for NeverConnect {
    type Stream = std::net::TcpStream;
    fn connect(
        &self,
        _: std::net::SocketAddr,
        _: &Deadline,
    ) -> Result<Self::Stream, crate::tcp::Error> {
        panic!("a retiring thread must retain its slot");
    }
}

struct PanicPayloadGate {
    entered: mpsc::Sender<()>,
    released: std::sync::Mutex<bool>,
    changed: std::sync::Condvar,
}

struct GatedPanicPayload(Arc<PanicPayloadGate>);
impl Drop for GatedPanicPayload {
    fn drop(&mut self) {
        self.0.entered.send(()).unwrap();
        let mut released = self.0.released.lock().unwrap();
        while !*released {
            released = self.0.changed.wait(released).unwrap();
        }
        panic!("injected panic-payload destructor failure");
    }
}

#[test]
fn cancelled_panic_cleanup_retains_work_charge() {
    let pool = Arc::new(Pool::new(1));
    let (entered, dropping) = mpsc::channel();
    let gate = Arc::new(PanicPayloadGate {
        entered,
        released: std::sync::Mutex::new(false),
        changed: std::sync::Condvar::new(),
    });
    let payload = Arc::clone(&gate);
    let cancellation = packetcraftr_core::budget::Cancellation::default();
    let parent =
        Deadline::new(Duration::from_secs(30)).with_cancellation(Some(cancellation.clone()));
    let control = Deadline::new(Duration::from_secs(30)).with_parent(Some(Arc::new(parent)));
    let permit = pool.admit().unwrap();
    let mut task = permit
        .spawn_with_control(&control, move || {
            std::panic::panic_any(GatedPanicPayload(payload))
        })
        .unwrap();
    dropping.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(task.try_take().is_none());
    assert!(pool.admit().is_err());
    cancellation.cancel();
    let pending = match task.wait(&control) {
        Waited::Pending(pending) => pending,
        Waited::Finished(_) => panic!("opaque panic payload cleanup was not retained"),
    };
    pending.retention_marker().mark_retained();
    assert!(pool.admit().is_err());
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    // The gated destructor itself panics. Its replacement is disposed while
    // charged, and the caller receives only an inert private failure marker.
    assert!(matches!(
        pending.wait(&Deadline::new(Duration::from_secs(5))),
        Waited::Finished(Err(_))
    ));
    let recovered = pool.admit().unwrap().spawn(|| 42).unwrap();
    assert_eq!(wait(recovered), 42);
}

struct PanickingConnect(Arc<PanicPayloadGate>);
impl crate::tcp::Provider for PanickingConnect {
    type Stream = std::net::TcpStream;
    fn connect(
        &self,
        _: std::net::SocketAddr,
        _: &Deadline,
    ) -> Result<Self::Stream, crate::tcp::Error> {
        std::panic::panic_any(GatedPanicPayload(Arc::clone(&self.0)));
    }
}

#[test]
fn tcp_panic_cleanup_retains_operation_budget() {
    let pool = Arc::new(Pool::new(2));
    let budget = crate::tcp::ConnectBudget::new(1);
    let (entered, dropping) = mpsc::channel();
    let gate = Arc::new(PanicPayloadGate {
        entered,
        released: std::sync::Mutex::new(false),
        changed: std::sync::Condvar::new(),
    });
    let control = Deadline::new(Duration::from_secs(30));
    let pending = budget
        .start_on(
            &pool,
            Arc::new(PanickingConnect(Arc::clone(&gate))),
            "127.0.0.1:9".parse().unwrap(),
            &control,
        )
        .unwrap();
    dropping.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(root_headroom(&pool), 1);
    assert!(matches!(
        budget.start_on(
            &pool,
            Arc::new(NeverConnect),
            "127.0.0.1:9".parse().unwrap(),
            &control
        ),
        Err(crate::tcp::Error::Capacity { limit: 1 })
    ));
    drop(pending);
    assert!(matches!(
        budget.start_on(
            &pool,
            Arc::new(NeverConnect),
            "127.0.0.1:9".parse().unwrap(),
            &control
        ),
        Err(crate::tcp::Error::Capacity { limit: 1 })
    ));
    assert_eq!(pool.snapshot().cleanup_retaining_capacity, 1);
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    let guard = std::time::Instant::now() + Duration::from_secs(5);
    while connect_headroom(&pool) == 0 || budget.active() != 0 {
        assert!(std::time::Instant::now() < guard);
        std::thread::yield_now();
    }
    assert_eq!(root_headroom(&pool), 2);
}

#[test]
fn cancelled_lookup_panic_cleanup_retains_allocation() {
    let root = Arc::new(Pool::new(2));
    let allocation = Arc::new(Admission::new(1, 1));
    let (entered, dropping) = mpsc::channel();
    let gate = Arc::new(PanicPayloadGate {
        entered,
        released: std::sync::Mutex::new(false),
        changed: std::sync::Condvar::new(),
    });
    let payload = Arc::clone(&gate);
    let cancellation = packetcraftr_core::budget::Cancellation::default();
    let parent =
        Deadline::new(Duration::from_secs(30)).with_cancellation(Some(cancellation.clone()));
    let control = Deadline::new(Duration::from_secs(30)).with_parent(Some(Arc::new(parent)));
    let caller_root = Arc::clone(&root);
    let caller_allocation = Arc::clone(&allocation);
    let (returned, result) = mpsc::channel();
    let caller = std::thread::spawn(move || {
        use packetcraftr_core::error::Classified;
        let outcome = crate::resolution::blocking_lookup_on(
            &control,
            move || std::panic::panic_any(GatedPanicPayload(payload)),
            &caller_allocation,
            &caller_root,
        );
        returned
            .send(outcome.err().map(|error| error.classification().code))
            .unwrap();
    });
    dropping.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(allocation.admit().is_err());
    assert_eq!(root_headroom(&root), 1);
    cancellation.cancel();
    assert_eq!(
        result.recv_timeout(Duration::from_secs(5)).unwrap(),
        Some(packetcraftr_core::error::Code::IoCancelled)
    );
    caller.join().unwrap();
    assert_eq!(allocation.snapshot().cleanup_retaining_capacity, 1);
    assert_eq!(root.snapshot().cleanup_retaining_capacity, 1);
    assert!(allocation.admit().is_err());
    assert_eq!(root_headroom(&root), 1);
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    let guard = std::time::Instant::now() + Duration::from_secs(5);
    while root_headroom(&root) != 2 || allocation.admit().is_err() {
        assert!(std::time::Instant::now() < guard);
        std::thread::yield_now();
    }
}

struct DummyStream(std::net::SocketAddr);
impl std::io::Read for DummyStream {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Ok(0)
    }
}
impl std::io::Write for DummyStream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl crate::tcp::Stream for DummyStream {
    fn peer_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        Ok(self.0)
    }
    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        Ok("127.0.0.1:40000".parse().unwrap())
    }
    fn set_read_timeout(&self, _: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }
    fn set_write_timeout(&self, _: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }
}

struct GatedConnect {
    entered: mpsc::Sender<()>,
    release: std::sync::Mutex<Option<mpsc::Receiver<()>>>,
}

impl crate::tcp::Provider for GatedConnect {
    type Stream = DummyStream;

    fn connect(
        &self,
        endpoint: std::net::SocketAddr,
        _: &Deadline,
    ) -> Result<Self::Stream, crate::tcp::Error> {
        let _ = self.entered.send(());
        if let Some(rx) = self.release.lock().unwrap().take() {
            let _ = rx.recv();
        }
        Ok(DummyStream(endpoint))
    }
}

#[test]
fn connect_budget_wait_change_wakes_on_publish_and_lease_drop() {
    let pool = Arc::new(Pool::new(2));
    let budget = Arc::new(crate::tcp::ConnectBudget::new(1));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let provider = Arc::new(GatedConnect {
        entered: entered_tx,
        release: std::sync::Mutex::new(Some(release_rx)),
    });
    let deadline = Deadline::new(Duration::from_secs(5));
    let observed = budget.epoch();
    let mut pending = budget
        .start_on(&pool, provider, "127.0.0.1:80".parse().unwrap(), &deadline)
        .unwrap();
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let waiter_budget = Arc::clone(&budget);
    let waiter_deadline = deadline.clone();
    let waiter = std::thread::spawn(move || {
        waiter_budget.wait_change(observed, Duration::from_secs(5), &waiter_deadline)
    });
    std::thread::sleep(Duration::from_millis(10));
    let release_at = std::time::Instant::now();
    release_tx.send(()).unwrap();
    assert!(waiter.join().unwrap());
    assert!(release_at.elapsed() < Duration::from_millis(500));

    let outcome = pending
        .poll()
        .unwrap()
        .expect("outcome visible after notify");
    let stream = outcome.result.unwrap();
    assert_eq!(budget.active(), 1);
    let after_publish = budget.epoch();
    drop(stream);
    assert_eq!(budget.active(), 0);
    assert!(budget.wait_change(after_publish, Duration::ZERO, &deadline));
}

#[test]
fn connect_budget_wait_change_interrupts_on_cancellation_and_expiry() {
    let budget = Arc::new(crate::tcp::ConnectBudget::new(1));
    let observed = budget.epoch();
    let cancellation = packetcraftr_core::budget::Cancellation::default();
    let deadline =
        Deadline::new(Duration::from_secs(30)).with_cancellation(Some(cancellation.clone()));
    let waiter_budget = Arc::clone(&budget);
    let waiter_deadline = deadline.clone();
    let started = std::time::Instant::now();
    let waiter = std::thread::spawn(move || {
        waiter_budget.wait_change(observed, Duration::from_secs(30), &waiter_deadline)
    });
    std::thread::sleep(Duration::from_millis(15));
    cancellation.cancel();
    assert!(!waiter.join().unwrap());
    assert!(started.elapsed() < Duration::from_millis(500));

    let short_deadline = Deadline::new(Duration::from_millis(30));
    let expiry_start = std::time::Instant::now();
    assert!(!budget.wait_change(observed, Duration::from_secs(5), &short_deadline));
    assert!(expiry_start.elapsed() < Duration::from_millis(500));
}

#[test]
fn connect_budget_rollback_notifies_waiters_when_pool_rejects_admission() {
    let pool = Arc::new(Pool::new(2));
    let budget = Arc::new(crate::tcp::ConnectBudget::new(1));
    let deadline = Deadline::new(Duration::from_secs(5));
    let held = pool.admit_connect().unwrap();
    let observed = budget.epoch();
    let result = budget.start_on(
        &pool,
        Arc::new(NeverConnect),
        "127.0.0.1:80".parse().unwrap(),
        &deadline,
    );
    assert!(matches!(result, Err(crate::tcp::Error::Capacity { .. })));
    assert_eq!(budget.active(), 0);
    assert!(budget.has_capacity());
    assert!(
        budget.wait_change(observed, Duration::ZERO, &deadline),
        "rolling back a budget lease after pool rejection must advance the epoch"
    );
    drop(held);
}
