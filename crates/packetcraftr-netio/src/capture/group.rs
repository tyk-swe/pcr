// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    ARMING, Captured, Limits, Metadata, Provider, Realized, RealizedSettings, Request, Session,
    Settings, Stats, admit,
};
use crate::{Error, interface::Id};
use packetcraftr_core::clock::{Clock, SystemClock};
use packetcraftr_core::{budget::Deadline, frame::LinkType};
use source::Owned;
use std::{
    collections::HashSet,
    fmt,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

mod source;

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WaitObservations {
    pub(crate) count: usize,
    pub(crate) min_timeout: Option<Duration>,
    pub(crate) max_timeout: Option<Duration>,
}

#[doc(hidden)]
#[derive(Default)]
pub struct WakeupSignal {
    generation: Mutex<u64>,
    changed: Condvar,
    #[cfg(test)]
    waits: Mutex<WaitObservations>,
}

impl WakeupSignal {
    pub(crate) fn snapshot(&self) -> u64 {
        *crate::workers::lock(&self.generation)
    }

    #[cfg(any(native_layer2, test))]
    pub(crate) fn notify(&self) {
        let mut generation = crate::workers::lock(&self.generation);
        *generation = generation.wrapping_add(1);
        drop(generation);
        self.changed.notify_all();
    }

    pub(crate) fn wait_timeout(&self, observed: u64, timeout: Duration) {
        #[cfg(test)]
        {
            let mut waits = crate::workers::lock(&self.waits);
            waits.count = waits.count.saturating_add(1);
            waits.min_timeout = Some(waits.min_timeout.map_or(timeout, |min| min.min(timeout)));
            waits.max_timeout = Some(waits.max_timeout.map_or(timeout, |max| max.max(timeout)));
        }
        let generation = crate::workers::lock(&self.generation);
        let _ = self
            .changed
            .wait_timeout_while(generation, timeout, |current| *current == observed)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }

    #[cfg(test)]
    pub(crate) fn wait_observations(&self) -> WaitObservations {
        *crate::workers::lock(&self.waits)
    }
}

/// Sources one group arms at once, leaving one native worker slot for other work.
pub const MAX_SOURCES: usize = crate::resources::WORKER_CAPACITY - 1;
/// Longest wait before the group rechecks cancellation or polls another source.
const POLL_SLICE: Duration = Duration::from_millis(5);
const MAX_INTERFACE_NAME_BYTES: usize = 4096;

#[derive(Clone, Debug)]
pub struct GroupRequest {
    pub interfaces: Vec<Id>,
    pub settings: super::Settings,
}

impl GroupRequest {
    pub fn new(interfaces: Vec<Id>, limits: Limits) -> Self {
        Self {
            interfaces,
            settings: Settings::new(limits),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        self.settings.validate_filter()?;
        let count = self.interfaces.len();
        if count == 0 || count > MAX_SOURCES {
            return Err(invalid("select 1..=15 capture interfaces"));
        }
        self.settings.validate_bounds()?;
        let mut identities = HashSet::new();
        for interface in &self.interfaces {
            if !interface.is_complete()
                || interface.name.len() > MAX_INTERFACE_NAME_BYTES
                || !identities.insert(interface.index)
            {
                return Err(invalid("interface identities must be distinct and bounded"));
            }
        }
        let limits = &self.settings.limits;
        if limits.max_frames < count || limits.max_bytes / count < limits.snap_length {
            return Err(invalid(
                "shared queues must hold at least one full snapshot per interface",
            ));
        }
        Ok(())
    }

    fn partition(&self) -> Vec<Request> {
        let count = self.interfaces.len();
        let limits = self.settings.limits;
        self.interfaces
            .iter()
            .enumerate()
            .map(|(index, interface)| Request {
                interface: interface.clone(),
                settings: Settings {
                    limits: Limits {
                        max_frames: limits.max_frames / count
                            + usize::from(index < limits.max_frames % count),
                        max_bytes: limits.max_bytes / count
                            + usize::from(index < limits.max_bytes % count),
                        ..limits
                    },
                    ..self.settings.clone()
                },
            })
            .collect()
    }
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidCaptureGroup { reason }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Arm,
    Ready,
    Receive,
    Shutdown,
    Stats,
}

impl fmt::Display for Phase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Arm => "arming",
            Self::Ready => "readiness",
            Self::Receive => "receive",
            Self::Shutdown => "shutdown",
            Self::Stats => "statistics",
        })
    }
}

#[derive(Clone, Debug)]
pub struct Source {
    pub index: usize,
    pub metadata: Metadata,
    pub limits: Limits,
    pub metadata_valid: bool,
    pub ready: bool,
    pub shutdown_confirmed: bool,
    pub statistics_valid: bool,
    pub observation_quality: super::ObservationQuality,
    pub statistics: Stats,
    pub delivered_frames: u64,
    pub delivered_bytes: u64,
}

/// Reported by [`Session::metadata`] for a group that admitted no source.
static UNARMED: Metadata = Metadata {
    interface: Id {
        name: String::new(),
        index: 0,
    },
    link_type: LinkType(0),
    snap_length: 0,
    native: RealizedSettings {
        buffer_size: Realized {
            requested: None,
            applied: None,
            effective: None,
        },
        timestamp_source: Realized {
            requested: None,
            applied: None,
            effective: None,
        },
        timestamp_precision: Realized {
            requested: None,
            applied: None,
            effective: None,
        },
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lifecycle {
    New,
    Armed,
    Ready,
    Closed,
}

pub struct Group<C: Session> {
    requests: Vec<Request>,
    sources: Vec<Owned<C>>,
    cleanup: Vec<Error>,
    shutdown_attempted: bool,
    cursor: usize,
    lifecycle: Lifecycle,
    wakeup: Arc<WakeupSignal>,
    shared_wakeup: bool,
    #[cfg(test)]
    poll_slice: Duration,
}

impl<C: Session> Group<C> {
    pub fn new(request: &GroupRequest) -> Result<Self, Error> {
        request.validate()?;
        let requests = request.partition();
        Ok(Self {
            sources: Vec::with_capacity(requests.len()),
            requests,
            cleanup: Vec::new(),
            shutdown_attempted: false,
            cursor: 0,
            lifecycle: Lifecycle::New,
            wakeup: Arc::new(WakeupSignal::default()),
            shared_wakeup: true,
            #[cfg(test)]
            poll_slice: POLL_SLICE,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_poll_slice(mut self, poll_slice: Duration) -> Self {
        self.poll_slice = poll_slice;
        self
    }

    pub fn arm<P: Provider<Capture = C>>(
        &mut self,
        provider: &P,
        deadline: &Deadline,
    ) -> Result<(), Error> {
        self.arm_sources(provider, deadline)
            .map_err(|error| self.fail(error))
    }

    fn arm_sources<P: Provider<Capture = C>>(
        &mut self,
        provider: &P,
        deadline: &Deadline,
    ) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::New {
            return Err(Error::CaptureGroupState);
        }
        self.lifecycle = Lifecycle::Armed;
        let deadline = crate::deadline::wall_clock(deadline)
            .map_err(|interrupted| Error::interrupted(interrupted, ARMING))?;
        for index in 0..self.requests.len() {
            admit(&deadline, ARMING)?;
            let request = &self.requests[index];
            let mut capture = provider.arm_capture(request, &deadline).map_err(|source| {
                Error::CaptureSource {
                    index,
                    interface: request.interface.clone(),
                    phase: Phase::Arm,
                    source: Box::new(source),
                }
            })?;
            if !capture.attach_group_wakeup(Arc::clone(&self.wakeup)) {
                self.shared_wakeup = false;
            }
            let owned = Owned::new(index, request, capture);
            let valid = owned.source.metadata_valid;
            self.sources.push(owned);
            if !valid {
                return Err(Error::CaptureSourceContract {
                    index,
                    reason: "activation metadata disagrees with the request",
                });
            }
            admit(&deadline, ARMING)?;
        }
        Ok(())
    }

    pub fn sources(&self) -> impl ExactSizeIterator<Item = &Source> {
        self.sources.iter().map(|source| &source.source)
    }

    pub fn snapshot(&self) -> Vec<Source> {
        self.sources.iter().map(Owned::snapshot).collect()
    }

    fn wait_sources_ready(&mut self, caller: &Deadline) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::Armed {
            return Err(Error::CaptureGroupState);
        }
        let Some(deadline) = super::wait_end(caller)? else {
            return Err(Error::CaptureReadiness {
                message: "capture readiness deadline expired".to_owned(),
            });
        };
        let control = Deadline::until(deadline, None).with_parent(Some(Arc::new(caller.clone())));
        for owned in &mut self.sources {
            super::check_readiness_control(&control)?;
            owned.wait_ready(&control)?;
        }
        super::check_readiness_control(&control)?;
        self.lifecycle = Lifecycle::Ready;
        Ok(())
    }

    /// Rotation after every returned record prevents a busy interface starving
    /// the others.
    fn receive_frame(&mut self, caller: &Deadline) -> Result<Option<Captured>, Error> {
        if self.lifecycle != Lifecycle::Ready {
            return Err(Error::CaptureGroupState);
        }
        let deadline = super::wait_end(caller)?;
        let immediate = Deadline::new(Duration::ZERO).with_parent(Some(Arc::new(caller.clone())));
        loop {
            caller.check_cancelled()?;
            // Snapshot before scanning all sources so updates racing with the
            // empty pass advance the generation and skip sleeping.
            let generation =
                (self.shared_wakeup && deadline.is_some()).then(|| self.wakeup.snapshot());
            for _ in 0..self.sources.len() {
                let index = self.cursor;
                self.cursor = (self.cursor + 1) % self.sources.len();
                if let Some(captured) = self.sources[index].poll(&immediate, caller)? {
                    return Ok(Some(captured));
                }
            }
            if !super::poll_should_continue(caller)? {
                return Ok(None);
            }
            let Some(remaining) = deadline.and_then(crate::deadline::remaining_before) else {
                return Ok(None);
            };
            #[cfg(test)]
            let poll_slice = self.poll_slice;
            #[cfg(not(test))]
            let poll_slice = POLL_SLICE;
            if let Some(observed) = generation {
                self.wakeup
                    .wait_timeout(observed, remaining.min(poll_slice));
                continue;
            }
            let index = self.cursor;
            self.cursor = (self.cursor + 1) % self.sources.len();
            let wait = remaining.min(poll_slice);
            let slice = Deadline::new(wait).with_parent(Some(Arc::new(caller.clone())));
            let started = SystemClock.now();
            if let Some(captured) = self.sources[index].poll(&slice, caller)? {
                return Ok(Some(captured));
            }
            // Test/injected providers may return early: keep the wait from busy-looping.
            if let Some(pause) = wait.checked_sub(started.elapsed()) {
                std::thread::sleep(pause.min(Duration::from_millis(1)));
            }
        }
    }

    fn fail(&mut self, error: Error) -> Error {
        let _ = self.shutdown_once();
        error
    }

    fn stop_all(&mut self) {
        self.lifecycle = Lifecycle::Closed;
        for owned in &mut self.sources {
            owned.request_stop(&mut self.cleanup);
        }
    }

    fn shutdown_all_until(&mut self, deadline: &Deadline) {
        let bounded = crate::deadline::wall_clock(deadline).ok();
        let deadline = bounded.as_ref().unwrap_or(deadline);
        self.stop_all();
        self.shutdown_attempted = true;
        for owned in &mut self.sources {
            owned.shutdown(deadline, &mut self.cleanup);
        }
    }

    /// Cleans up an operation once. Use `Session::shutdown_until` to retry unfinished joins.
    pub fn shutdown_once(&mut self) -> Result<(), Error> {
        if !self.shutdown_attempted {
            return self.shutdown();
        }
        self.cleanup_result()
    }

    fn cleanup_result(&self) -> Result<(), Error> {
        let mut failures = self.cleanup.iter().cloned().chain(
            self.sources
                .iter()
                .filter_map(|owned| owned.pending_shutdown.clone()),
        );
        let Some(first) = failures.next() else {
            return Ok(());
        };
        let remaining: Vec<_> = failures.collect();
        if remaining.is_empty() {
            Err(first)
        } else {
            Err(Error::CaptureCleanup {
                first: Box::new(first),
                remaining,
            })
        }
    }
}

impl<C: Session> Session for Group<C> {
    fn observation_quality(&self) -> super::ObservationQuality {
        self.sources
            .iter()
            .map(Owned::current_observation_quality)
            .reduce(super::ObservationQuality::combine)
            .unwrap_or_default()
    }
    fn metadata(&self) -> &Metadata {
        self.sources
            .first()
            .map_or(&UNARMED, |owned| &owned.source.metadata)
    }

    fn source_count(&self) -> usize {
        self.sources.len()
    }

    fn source_metadata(&self, source: usize) -> Option<&Metadata> {
        self.sources.get(source).map(|owned| &owned.source.metadata)
    }

    fn wait_ready(&mut self, caller: &Deadline) -> Result<(), Error> {
        self.wait_sources_ready(caller)
            .map_err(|error| self.fail(error))
    }

    fn next_captured_frame(&mut self, caller: &Deadline) -> Result<Option<Captured>, Error> {
        self.receive_frame(caller).map_err(|error| self.fail(error))
    }

    fn request_stop(&mut self) -> Result<(), Error> {
        self.stop_all();
        self.cleanup.first().cloned().map_or(Ok(()), Err)
    }

    fn shutdown(&mut self) -> Result<(), Error> {
        self.shutdown_until(&Deadline::new(super::CLEANUP_TIMEOUT))
    }

    fn shutdown_until(&mut self, deadline: &Deadline) -> Result<(), Error> {
        self.shutdown_all_until(deadline);
        self.cleanup_result()
    }

    fn shutdown_pending(&self) -> bool {
        self.sources
            .iter()
            .any(|owned| owned.pending_shutdown.is_some())
    }

    fn final_stats_available(&self) -> bool {
        !self.sources.is_empty()
            && self
                .sources
                .iter()
                .all(|owned| owned.source.statistics_valid)
    }

    fn stats(&self) -> Stats {
        self.sources.iter().fold(Stats::default(), |total, source| {
            let value = source.current_stats();
            Stats {
                received_frames: total.received_frames.saturating_add(value.received_frames),
                received_bytes: total.received_bytes.saturating_add(value.received_bytes),
                dropped_frames: total.dropped_frames.saturating_add(value.dropped_frames),
                dropped_bytes: total.dropped_bytes.saturating_add(value.dropped_bytes),
                overflow_events: total.overflow_events.saturating_add(value.overflow_events),
                receiver_dropped_frames: total
                    .receiver_dropped_frames
                    .saturating_add(value.receiver_dropped_frames),
            }
        })
    }
}

impl<C: Session> Drop for Group<C> {
    fn drop(&mut self) {
        let _ = self.shutdown_once();
    }
}

#[cfg(test)]
mod tests;
