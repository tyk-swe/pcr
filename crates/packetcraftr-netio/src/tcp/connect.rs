// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::{
    tcp::{ConnectOutcome, Connection, Error, Provider},
    workers::{self, Task},
};
use packetcraftr_core::budget::{Cancelled, Deadline};
use packetcraftr_core::clock::{Clock, SystemClock};
use std::{
    net::SocketAddr,
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    attempted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    Running,
    Complete,
    /// The worker panicked before reporting an outcome.
    Failed,
}

/// Pollable bounded connect. Dropping it cancels unstarted work.
pub struct PendingConnect<S> {
    task: Task<ConnectOutcome<S>>,
    cancel: Arc<Mutex<CancelState>>,
    progress: Progress,
}
impl<S> PendingConnect<S> {
    pub fn cancel(&mut self) -> bool {
        let mut state = workers::lock(&self.cancel);
        state.cancelled = true;
        state.attempted
    }

    pub fn poll(&mut self) -> Result<Option<ConnectOutcome<S>>, Error> {
        match self.progress {
            Progress::Complete => return Err(Error::Completed),
            Progress::Failed => return Err(Error::Worker),
            Progress::Running => {}
        }
        match self.task.try_take() {
            None => Ok(None),
            Some(Ok(outcome)) => {
                self.progress = Progress::Complete;
                Ok(Some(outcome))
            }
            Some(Err(_)) => {
                self.progress = Progress::Failed;
                Err(Error::Worker)
            }
        }
    }

    /// Returns `None` if `deadline` expires or is cancelled while work is pending.
    pub fn wait(&mut self, deadline: &Deadline) -> Result<Option<ConnectOutcome<S>>, Error> {
        self.task.wait_ready(deadline);
        self.poll()
    }
}
impl<S> Drop for PendingConnect<S> {
    fn drop(&mut self) {
        self.cancel();
        if self.progress == Progress::Running {
            self.task.retention_marker().mark_retained();
        }
        // A running worker keeps its permit through provider cleanup.
    }
}

pub struct ConnectBudget {
    state: Arc<BudgetState>,
}

struct BudgetState {
    capacity: usize,
    active: AtomicUsize,
    epoch: Mutex<u64>,
    changed: Condvar,
}

impl BudgetState {
    fn notify(&self) {
        let mut epoch = workers::lock(&self.epoch);
        *epoch = epoch.wrapping_add(1);
        drop(epoch);
        self.changed.notify_all();
    }
}

pub(crate) struct Lease {
    state: Arc<BudgetState>,
    notify_on_drop: bool,
}

impl Lease {
    fn rollback(mut self) {
        self.notify_on_drop = false;
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.state.active.fetch_sub(1, Ordering::AcqRel);
        if self.notify_on_drop {
            self.state.notify();
        }
    }
}

impl ConnectBudget {
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Arc::new(BudgetState {
                capacity,
                active: AtomicUsize::new(0),
                epoch: Mutex::new(0),
                changed: Condvar::new(),
            }),
        }
    }

    pub fn capacity(&self) -> usize {
        self.state.capacity
    }

    pub fn epoch(&self) -> u64 {
        *workers::lock(&self.state.epoch)
    }

    /// Blocks until the budget epoch advances past `observed`, `max_wait` elapses,
    /// or `deadline` expires or is cancelled. Returns `true` if the epoch changed.
    pub fn wait_change(&self, observed: u64, max_wait: Duration, deadline: &Deadline) -> bool {
        let mut epoch = workers::lock(&self.state.epoch);
        if *epoch != observed {
            return true;
        }
        if max_wait.is_zero() {
            return false;
        }
        let started = SystemClock.now();
        loop {
            if *epoch != observed {
                return true;
            }
            let Ok(deadline_remaining) = deadline.live_remaining() else {
                return false;
            };
            let wait_remaining = max_wait.saturating_sub(started.elapsed());
            if wait_remaining.is_zero() {
                return false;
            }
            let slice = wait_remaining
                .min(deadline_remaining)
                .min(crate::deadline::POLL_INTERVAL);
            let (guard, _) = self
                .state
                .changed
                .wait_timeout(epoch, slice)
                .unwrap_or_else(PoisonError::into_inner);
            epoch = guard;
        }
    }

    #[cfg(test)]
    pub(crate) fn active(&self) -> usize {
        self.state.active.load(Ordering::Acquire)
    }

    fn lease(&self) -> Result<Lease, Error> {
        self.state
            .active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < self.state.capacity).then_some(active + 1)
            })
            .map_err(|_| Error::Capacity {
                limit: self.state.capacity,
            })?;
        Ok(Lease {
            state: Arc::clone(&self.state),
            notify_on_drop: true,
        })
    }

    pub fn start<P>(
        &self,
        provider: Arc<P>,
        endpoint: SocketAddr,
        caller: &Deadline,
    ) -> Result<PendingConnect<P::Stream>, Error>
    where
        P: Provider + 'static,
        P::Stream: 'static,
    {
        self.start_on(workers::shared(), provider, endpoint, caller)
    }

    pub(crate) fn start_on<P>(
        &self,
        pool: &Arc<workers::Pool>,
        provider: Arc<P>,
        endpoint: SocketAddr,
        caller: &Deadline,
    ) -> Result<PendingConnect<P::Stream>, Error>
    where
        P: Provider + 'static,
        P::Stream: 'static,
    {
        let lease = self.lease()?;
        start_on(pool, provider, endpoint, caller, Some(lease))
    }
}

pub fn start_connect<P>(
    provider: Arc<P>,
    endpoint: SocketAddr,
    caller: &Deadline,
) -> Result<PendingConnect<P::Stream>, Error>
where
    P: Provider + 'static,
    P::Stream: 'static,
{
    start_on(workers::shared(), provider, endpoint, caller, None)
}

pub(crate) fn start_on<P>(
    pool: &Arc<workers::Pool>,
    provider: Arc<P>,
    endpoint: SocketAddr,
    caller: &Deadline,
    lease: Option<Lease>,
) -> Result<PendingConnect<P::Stream>, Error>
where
    P: Provider + 'static,
    P::Stream: 'static,
{
    let deadline = match caller.detach() {
        Ok(deadline) => deadline,
        Err(interrupted) => {
            if let Some(lease) = lease {
                lease.rollback();
            }
            return Err(Error::interrupted(interrupted));
        }
    };
    if deadline.limit() > crate::deadline::MAX_WAIT {
        if let Some(lease) = lease {
            lease.rollback();
        }
        return Err(Error::Timeout);
    }
    let started = SystemClock.now();
    let started_at = SystemClock.wall_now();
    let permit = match pool.admit_connect() {
        Ok(permit) => permit,
        Err(exhausted) => {
            if let Some(lease) = lease {
                lease.rollback();
            }
            return Err(Error::Capacity {
                limit: exhausted.capacity,
            });
        }
    };
    let on_publish: Option<Box<dyn Fn() + Send + Sync>> = lease.as_ref().map(|lease| {
        let state = Arc::clone(&lease.state);
        Box::new(move || state.notify()) as Box<dyn Fn() + Send + Sync>
    });
    let cancel = Arc::new(Mutex::new(CancelState::default()));
    let cancelled = Arc::clone(&cancel);
    let dispatch_control = deadline.clone();
    let task = permit
        .spawn_with_control_and_notify(&dispatch_control, on_publish, move |slot| {
            let lease_guard = lease.map(Arc::new);
            let connection_lease = lease_guard.clone();
            let outcome = workers::unwind_after_cleanup(|| {
                let _lease = connection_lease;
                let admitted = {
                    let mut state = workers::lock(&cancelled);
                    let admitted = if state.cancelled {
                        Err(Error::Cancelled(Cancelled))
                    } else {
                        deadline
                            .live_remaining()
                            .map(drop)
                            .map_err(Error::interrupted)
                    };
                    state.attempted = admitted.is_ok();
                    admitted
                };
                let attempted = admitted.is_ok();
                let result = admitted.and_then(|()| {
                    let stream = provider.connect(endpoint, &deadline)?;
                    // A provider may return after cancellation or expiry. Close its
                    // stream before releasing admission instead of publishing success.
                    let state = workers::lock(&cancelled);
                    if state.cancelled {
                        return Err(Error::Cancelled(Cancelled));
                    }
                    deadline.live_remaining().map_err(Error::interrupted)?;
                    Ok(Connection::new(stream, slot.into_socket(), _lease))
                });
                ConnectOutcome {
                    attempted,
                    started_at,
                    completed_at: SystemClock.wall_now(),
                    elapsed: started.elapsed(),
                    result,
                }
            });
            drop(lease_guard);
            outcome
        })
        .map_err(|error| match dispatch_control.enforce() {
            Err(interrupted) => Error::interrupted(interrupted),
            Ok(()) => Error::Spawn(error),
        })?;
    Ok(PendingConnect {
        task,
        cancel,
        progress: Progress::Running,
    })
}
