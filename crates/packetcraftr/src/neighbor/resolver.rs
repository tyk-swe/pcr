// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::clock::{Clock, SystemClock};
use std::sync::Arc;

use bytes::Bytes;
use packetcraftr_core::budget::Deadline;
use packetcraftr_core::frame::Frame;

use packetcraftr_core::packet::MacAddress;
use packetcraftr_netio::{
    capture::{self, Session},
    link::{Capability, Mode},
    route::{Decision, Scope, SelectionReason},
    transmit::{self, Layer2Frame},
};

use super::cache::{NeighborCache, NeighborCacheKey};
use super::error::{invalid_options, map_io_error, spent_io_error};
use super::evidence::{
    EvidenceBuffer, validate_captured_frame, validate_neighbor_send, validate_request,
};
use super::options::{Bounds, Options};
use super::wire::{build_request_frame, match_neighbor_response};
use super::{Error, Request, Resolution};

fn discovery_decision(request: &Request) -> Decision {
    Decision {
        interface: request.interface.clone(),
        source_mac: Some(request.interface_mac),
        selected_source: None,
        preferred_source: None,
        next_hop: None,
        selection_reason: SelectionReason::InterfaceOnly,
        destination_scope: Scope::Unspecified,
        mtu: request.mtu,
        capability: Capability::Layer2,
        link_type: request.link_type,
    }
}

struct ExchangeOutcome {
    mac_address: Option<MacAddress>,
    attempts: u32,
    captured: Vec<Frame>,
    evidence_truncated: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct State {
    options: Options,
    cache: Arc<NeighborCache>,
    answers: Answers,
}

/// Where answers live beside the shared cache.
#[derive(Clone, Debug)]
enum Answers {
    Shared,
    /// One operation's answers, kept for the whole operation so the shared
    /// cache never holds an entry longer, or more entries, than configured.
    Operation {
        cache: Arc<NeighborCache>,
        /// At least one per neighbor the operation may resolve, so no answer
        /// is evicted and requested again.
        max_entries: usize,
    },
}

impl Answers {
    /// Answers kept for an operation resolving up to `max_neighbors`, in the
    /// same operation cache when one is already pinned.
    fn pinned(&self, max_neighbors: usize) -> Self {
        match self {
            Self::Shared => Self::Operation {
                cache: Arc::default(),
                max_entries: max_neighbors,
            },
            Self::Operation { cache, max_entries } => Self::Operation {
                cache: Arc::clone(cache),
                max_entries: max_neighbors.max(*max_entries),
            },
        }
    }
}

impl State {
    /// Pin answers used by this operation without changing capture bounds.
    /// Cached answers need no discovery capture or capture-limit validation.
    pub(crate) fn for_operation(&self, max_neighbors: usize) -> Self {
        Self {
            answers: self.answers.pinned(max_neighbors),
            ..self.clone()
        }
    }

    /// Fresh caches under the same validated resolver configuration.
    pub(crate) fn fresh(&self) -> Self {
        Self {
            options: self.options.clone(),
            cache: Arc::new(NeighborCache::default()),
            answers: Answers::Shared,
        }
    }

    pub(crate) fn try_new(options: Options) -> Result<Self, Error> {
        options.validate()?;
        Ok(Self {
            options,
            cache: Arc::new(NeighborCache::default()),
            answers: Answers::Shared,
        })
    }

    /// A resolver sharing this cache that sends one request under `bounds`.
    pub(crate) fn single_attempt(&self, bounds: Bounds) -> Result<Self, Error> {
        Self::try_new(self.options.single_attempt(bounds)).map(|state| Self {
            cache: Arc::clone(&self.cache),
            answers: self.answers.clone(),
            ..state
        })
    }

    /// A resolver sharing this cache that sends at most one request per
    /// fresh resolution under `bounds`. Its answers also live in a cache of
    /// its own for the whole operation, so a resolution never has to run
    /// twice inside it, sized for at least `max_neighbors` answers.
    pub(crate) fn one_attempt(&self, bounds: Bounds, max_neighbors: usize) -> Result<Self, Error> {
        Self::try_new(self.options.one_attempt(bounds)).map(|state| Self {
            cache: Arc::clone(&self.cache),
            answers: self.answers.pinned(max_neighbors),
            ..state
        })
    }

    /// The most requests one resolution sends.
    pub(crate) fn max_attempts(&self) -> u32 {
        self.options.max_attempts
    }

    /// The unexpired cache entry for `request`, without sending anything.
    pub(crate) fn cached(&self, request: &Request) -> Result<Option<MacAddress>, Error> {
        validate_request(request)?;
        self.lookup(&NeighborCacheKey::from(request))
    }

    pub(crate) fn cached_with_clock<K: Clock>(
        &self,
        request: &Request,
        clock: &K,
    ) -> Result<Option<MacAddress>, Error> {
        validate_request(request)?;
        self.lookup_with_clock(&NeighborCacheKey::from(request), clock)
    }

    fn lookup(&self, key: &NeighborCacheKey) -> Result<Option<MacAddress>, Error> {
        let Answers::Operation {
            cache: operation,
            max_entries,
        } = &self.answers
        else {
            return self.cache.get(key);
        };
        if let Some(mac_address) = operation.get(key)? {
            return Ok(Some(mac_address));
        }
        let shared = self.cache.get(key)?;
        // The operation keeps a shared answer it relied on, so the entry's
        // expiry cannot invite another request within the operation.
        if let Some(mac_address) = shared {
            operation.insert(
                mac_address,
                key.clone(),
                &self.options.for_operation(*max_entries),
            )?;
        }
        Ok(shared)
    }

    fn lookup_with_clock<K: Clock>(
        &self,
        key: &NeighborCacheKey,
        clock: &K,
    ) -> Result<Option<MacAddress>, Error> {
        let Answers::Operation {
            cache: operation,
            max_entries,
        } = &self.answers
        else {
            return self.cache.get_with_clock(key, || clock.now());
        };
        if let Some(mac_address) = operation.get_with_clock(key, || clock.now())? {
            return Ok(Some(mac_address));
        }
        let shared = self.cache.get_with_clock(key, || clock.now())?;
        if let Some(mac_address) = shared {
            operation.insert_with_clock(
                mac_address,
                key.clone(),
                &self.options.for_operation(*max_entries),
                || clock.now(),
            )?;
        }
        Ok(shared)
    }

    #[cfg(test)]
    fn remember(&self, mac_address: MacAddress, key: NeighborCacheKey) -> Result<(), Error> {
        self.remember_with_clock(mac_address, key, &SystemClock)
    }

    fn remember_with_clock<K: Clock>(
        &self,
        mac_address: MacAddress,
        key: NeighborCacheKey,
        clock: &K,
    ) -> Result<(), Error> {
        if let Answers::Operation {
            cache: operation,
            max_entries,
        } = &self.answers
        {
            operation.insert_with_clock(
                mac_address,
                key.clone(),
                &self.options.for_operation(*max_entries),
                || clock.now(),
            )?;
        }
        self.cache
            .insert_with_clock(mac_address, key, &self.options, || clock.now())
    }

    #[cfg(test)]
    pub(crate) fn over<'a, T, C>(&'a self, transmit: &'a T, capture: &'a C) -> Active<'a, T, C> {
        self.over_with_clock(transmit, capture, &SystemClock)
    }

    pub(crate) fn over_with_clock<'a, T, C, K: Clock>(
        &'a self,
        transmit: &'a T,
        capture: &'a C,
        clock: &'a K,
    ) -> Active<'a, T, C, K> {
        Active {
            transmit,
            capture,
            state: self,
            clock,
        }
    }
}

impl Default for State {
    fn default() -> Self {
        Self::try_new(Options::default()).expect("default neighbor resolution options are valid")
    }
}

pub(crate) struct Active<'a, T, C, K = SystemClock> {
    transmit: &'a T,
    capture: &'a C,
    state: &'a State,
    clock: &'a K,
}

impl<T, C, K> Active<'_, T, C, K>
where
    T: transmit::Provider,
    C: capture::Provider,
    K: Clock,
{
    pub(crate) fn resolve(
        &self,
        request: &Request,
        deadline: &Deadline,
    ) -> Result<Resolution, Error> {
        validate_request(request)?;
        let cache_key = NeighborCacheKey::from(request);
        if let Some(mac_address) = self.state.lookup_with_clock(&cache_key, self.clock)? {
            return Ok(Resolution {
                mac_address,
                attempts: 0,
                request_bytes: 0,
                cache_hit: true,
                captured: Vec::new(),
                evidence_truncated: false,
                capture_statistics: capture::Stats::default(),
            });
        }

        let request_bytes = build_request_frame(request)?;
        let decision = discovery_decision(request);
        let capture_request = capture::Request::new(
            request.interface.clone(),
            self.state.options.capture_limits(),
        );
        capture_request
            .validate()
            .map_err(|error| map_io_error(request, "validating capture request", error))?;
        let mut capture = self
            .capture
            .arm_capture(&capture_request, deadline)
            .map_err(|error| map_io_error(request, "arming capture", error))?;
        let primary = self.exchange(
            request,
            &request_bytes,
            transmit::Route {
                decision: &decision,
                mode: Mode::Layer2,
                lookup_destination: None,
            },
            &mut capture,
            deadline,
        );
        let cleanup = capture.shutdown();
        // A successful shutdown makes these final discovery-session statistics.
        let statistics = capture.stats();
        let outcome = match (primary, cleanup) {
            (Ok(outcome), Ok(())) => outcome,
            (Err(error), Ok(())) => return Err(error),
            (Ok(outcome), Err(cleanup)) => {
                return Err(Error::Cleanup {
                    interface: request.interface.name.clone(),
                    target: request.target,
                    attempts: outcome.attempts,
                    source: cleanup,
                });
            }
            (Err(operation), Err(cleanup)) => {
                return Err(Error::OperationAndCleanup {
                    interface: request.interface.name.clone(),
                    target: request.target,
                    operation: Box::new(operation),
                    cleanup,
                });
            }
        };
        statistics
            .validate()
            .map_err(|error| map_io_error(request, "validating capture statistics", error))?;
        if let Some(error) = statistics.evidence_loss_error() {
            return Err(map_io_error(
                request,
                "checking capture completeness",
                error,
            ));
        }

        let Some(mac_address) = outcome.mac_address else {
            return Err(Error::NotFound {
                interface: request.interface.name.clone(),
                target: request.target,
                attempts: outcome.attempts,
                request_bytes: request_bytes.len(),
                captured: outcome.captured,
                evidence_truncated: outcome.evidence_truncated,
                capture_statistics: statistics,
            });
        };
        self.state
            .remember_with_clock(mac_address, cache_key, self.clock)?;
        Ok(Resolution {
            mac_address,
            attempts: outcome.attempts,
            request_bytes: request_bytes.len(),
            cache_hit: false,
            captured: outcome.captured,
            evidence_truncated: outcome.evidence_truncated,
            capture_statistics: statistics,
        })
    }
}

impl<T, C, K> Active<'_, T, C, K>
where
    T: transmit::Provider,
    C: capture::Provider,
    K: Clock,
{
    fn exchange<S: Session>(
        &self,
        request: &Request,
        request_bytes: &Bytes,
        route: transmit::Route<'_>,
        capture: &mut S,
        deadline: &Deadline,
    ) -> Result<ExchangeOutcome, Error> {
        let cancellation = deadline.cancellation().cloned();
        let Ok(ready) = deadline.for_wait(self.state.options.attempt_timeout) else {
            return Ok(ExchangeOutcome {
                mac_address: None,
                attempts: 0,
                captured: Vec::new(),
                evidence_truncated: false,
            });
        };
        capture
            .wait_ready(&ready)
            .map_err(|error| map_io_error(request, "waiting for capture readiness", error))?;
        let mut evidence = EvidenceBuffer::new(&self.state.options);
        self.drain_pre_request(request, capture, &mut evidence, &cancellation)?;

        let mut attempts = 0;
        for attempt in 1..=self.state.options.max_attempts {
            let Ok(attempt_budget) = deadline.bounded_timeout(self.state.options.attempt_timeout)
            else {
                break;
            };
            let attempt_deadline = self
                .clock
                .now()
                .checked_add(attempt_budget)
                .ok_or_else(|| invalid_options("attempt deadline overflowed".to_owned()))?;
            let frame = Layer2Frame::try_new(request_bytes, route)
                .map_err(|error| map_io_error(request, "constructing discovery frame", error))?;
            if deadline.live_remaining().is_err() {
                break;
            }
            attempts = attempt;
            let report = self
                .transmit
                .send(transmit::Outbound::Layer2(frame))
                .map_err(|error| map_io_error(request, "sending discovery request", error))?;
            validate_neighbor_send(request, request_bytes, &report)?;
            let freshness_marker = report.timing().freshness_marker().monotonic();

            let clock = self.clock.clone();
            let wait = Deadline::with_time_source(attempt_budget, move || clock.now())
                .with_cancellation(cancellation.clone())
                .with_parent(Some(Arc::new(deadline.clone())));
            while self.clock.now() < attempt_deadline {
                if wait.live_remaining().is_err() {
                    break;
                }
                let captured_frame = match capture.next_captured_frame(&wait) {
                    Ok(captured_frame) => captured_frame,
                    Err(source) => {
                        return Err(spent_io_error(
                            request,
                            "receiving discovery response",
                            source,
                            evidence.spent(attempt),
                        ));
                    }
                };
                let Some(captured_frame) = captured_frame else {
                    break;
                };
                let capture::Captured {
                    frame, received_at, ..
                } = captured_frame;
                if wait.live_remaining().is_err() {
                    evidence.retain(frame);
                    break;
                }
                validate_captured_frame(request, &frame, self.state.options.snap_length)?;
                if received_at.is_none_or(|received_at| {
                    received_at < freshness_marker || received_at > attempt_deadline
                }) {
                    evidence.retain(frame);
                    continue;
                }
                let response = match_neighbor_response(request, &frame);
                if let Some(mac_address) = response {
                    evidence.retain_matching(frame);
                    return {
                        let (captured, evidence_truncated) = evidence.into_evidence();
                        Ok(ExchangeOutcome {
                            mac_address: Some(mac_address),
                            attempts: attempt,
                            captured,
                            evidence_truncated,
                        })
                    };
                }
                evidence.retain(frame);
            }
        }
        if let Err(cancelled) = deadline.check_cancelled() {
            return Err(spent_io_error(
                request,
                "waiting for discovery response",
                cancelled.into(),
                evidence.spent(attempts),
            ));
        }
        let (captured, evidence_truncated) = evidence.into_evidence();
        Ok(ExchangeOutcome {
            mac_address: None,
            attempts,
            captured,
            evidence_truncated,
        })
    }

    fn drain_pre_request<S: Session>(
        &self,
        request: &Request,
        capture: &mut S,
        evidence: &mut EvidenceBuffer,
        cancellation: &Option<packetcraftr_core::budget::Cancellation>,
    ) -> Result<(), Error> {
        let queued = Deadline::immediate(cancellation.clone());
        for _ in 0..self.state.options.max_capture_queue_frames {
            let Some(captured_frame) = capture
                .next_captured_frame(&queued)
                .map_err(|error| map_io_error(request, "draining pre-request capture", error))?
            else {
                break;
            };
            validate_captured_frame(
                request,
                &captured_frame.frame,
                self.state.options.snap_length,
            )?;
            evidence.retain(captured_frame.frame);
        }
        Ok(())
    }
}

mod batch;

pub(crate) use batch::{BatchItem, BatchOptions, BatchOutcome, HostBudget};

#[cfg(test)]
mod tests;
