// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use packetcraftr_core::budget::Deadline;
use packetcraftr_core::frame::Frame;
use packetcraftr_core::packet::MacAddress;
use packetcraftr_netio::{
    capture::{self, Session},
    link::Mode,
    transmit::{self, Layer2Frame},
};

use super::discovery_decision;
use crate::clock::Clock;
use crate::neighbor::cache::NeighborCacheKey;
use crate::neighbor::error::{invalid_options, invalid_request, map_io_error, spent_io_error};
use crate::neighbor::evidence::{
    EvidenceBuffer, validate_captured_frame, validate_neighbor_send, validate_request,
};
use crate::neighbor::wire::{
    ReplyIndexKey, build_request_frame, extract_reply_index_key, match_neighbor_response,
};
use crate::neighbor::{Active, Error, Request};

const BURST_POLL_INTERVAL: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostBudget {
    Deadline(Instant),
    StartOnSend {
        duration: Duration,
        floor: Option<Instant>,
    },
}

impl HostBudget {
    pub(crate) fn deadline(deadline: Instant) -> Self {
        Self::Deadline(deadline)
    }

    pub(crate) fn start_on_send(duration: Duration) -> Self {
        Self::StartOnSend {
            duration,
            floor: None,
        }
    }

    pub(crate) fn latest(left: Option<Self>, right: Option<Self>) -> Option<Self> {
        match (left?, right?) {
            (Self::Deadline(a), Self::Deadline(b)) => Some(Self::Deadline(a.max(b))),
            (
                Self::StartOnSend {
                    duration: d1,
                    floor: f1,
                },
                Self::StartOnSend {
                    duration: d2,
                    floor: f2,
                },
            ) => Some(Self::StartOnSend {
                duration: d1.max(d2),
                floor: match (f1, f2) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                },
            }),
            (Self::Deadline(d), Self::StartOnSend { duration, floor })
            | (Self::StartOnSend { duration, floor }, Self::Deadline(d)) => {
                Some(Self::StartOnSend {
                    duration,
                    floor: Some(floor.map_or(d, |f| f.max(d))),
                })
            }
        }
    }

    fn resolve_at(self, started_at: Instant) -> Option<Instant> {
        match self {
            Self::Deadline(deadline) => Some(deadline),
            Self::StartOnSend { duration, floor } => {
                let derived = started_at.checked_add(duration)?;
                Some(floor.map_or(derived, |f| f.max(derived)))
            }
        }
    }

    pub(crate) fn deadline_for(self, started_at: Option<Instant>) -> Option<Instant> {
        match self {
            Self::Deadline(deadline) => Some(deadline),
            Self::StartOnSend { .. } => self.resolve_at(started_at?),
        }
    }

    pub(crate) fn is_expired_before_start(self, now: Instant) -> bool {
        match self {
            Self::Deadline(deadline) => now >= deadline,
            Self::StartOnSend { duration, floor } => {
                duration.is_zero() && floor.is_none_or(|f| now >= f)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct BatchItem {
    pub(crate) request: Request,
    pub(crate) host_budget: Option<HostBudget>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BatchOptions {
    pub(crate) max_attempts: u32,
    pub(crate) max_in_flight: usize,
    pub(crate) probes_per_second: Option<u32>,
}

#[derive(Clone, Debug)]
pub(crate) enum BatchOutcome {
    Resolved {
        mac_address: MacAddress,
        attempts: u32,
        cache_hit: bool,
        observed_at: Option<SystemTime>,
        started_at: Option<Instant>,
        resolved_at: Instant,
    },
    Silent {
        attempts: u32,
        request_bytes: usize,
        started_at: Option<Instant>,
        completed_at: Instant,
    },
    HostExpired {
        completed_attempts: u32,
        started_at: Option<Instant>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct BatchResolution {
    pub(crate) outcomes: Vec<BatchOutcome>,
    pub(crate) stats: crate::Stats,
    pub(crate) last_sent_at: Option<Instant>,
    pub(crate) captured: Vec<Frame>,
    pub(crate) evidence_truncated: bool,
}

#[derive(Debug)]
pub(crate) struct BatchError {
    pub(crate) item_index: Option<usize>,
    pub(crate) source: Box<Error>,
}

impl BatchError {
    fn batch(source: Error) -> Self {
        Self {
            item_index: None,
            source: Box::new(source),
        }
    }

    fn item(index: usize, source: Error) -> Self {
        Self {
            item_index: Some(index),
            source: Box::new(source),
        }
    }
}

struct PendingSlot {
    output_index: usize,
    request: Request,
    cache_key: NeighborCacheKey,
    reply_key: ReplyIndexKey,
    request_bytes: Bytes,
    host_budget: Option<HostBudget>,
    host_deadline: Option<Instant>,
    started_at: Option<Instant>,
    attempts: u32,
    completed_attempts: u32,
    last_attempt_ended_at: Option<Instant>,
    state: SlotState,
}

enum SlotState {
    Pending,
    Resolved {
        mac_address: MacAddress,
        observed_at: Option<SystemTime>,
        resolved_at: Instant,
    },
    HostExpired,
}

#[derive(Clone, Copy)]
struct InFlight {
    freshness_marker: Instant,
    attempt_deadline: Instant,
}

struct BatchExchangeOutcome {
    total_sent: u64,
    total_sent_bytes: u64,
    last_sent_at: Option<Instant>,
    captured: Vec<Frame>,
    evidence_truncated: bool,
}

impl<T, C, K> Active<'_, T, C, K>
where
    T: transmit::Provider,
    C: capture::Provider,
    K: Clock,
{
    pub(crate) fn resolve_batch(
        &self,
        items: &[BatchItem],
        options: BatchOptions,
        deadline: &Deadline,
    ) -> Result<BatchResolution, BatchError> {
        if items.is_empty() {
            return Ok(BatchResolution {
                outcomes: Vec::new(),
                stats: crate::Stats::default(),
                last_sent_at: None,
                captured: Vec::new(),
                evidence_truncated: false,
            });
        }
        if options.max_attempts == 0 {
            return Err(BatchError::batch(invalid_options(
                "max_attempts must be at least 1".to_owned(),
            )));
        }
        if options.max_in_flight == 0 {
            return Err(BatchError::batch(invalid_options(
                "max_in_flight must be at least 1".to_owned(),
            )));
        }
        let pacing_interval =
            crate::clock::rate_delay(1, options.probes_per_second).ok_or_else(|| {
                BatchError::batch(invalid_options("probes_per_second is invalid".to_owned()))
            })?;

        let interface = &items[0].request.interface;
        let mut outcomes: Vec<Option<BatchOutcome>> = vec![None; items.len()];
        let mut slots = Vec::new();
        let now = self.clock.now();

        for (index, item) in items.iter().enumerate() {
            validate_request(&item.request).map_err(|error| BatchError::item(index, error))?;
            if item.request.interface != *interface {
                return Err(BatchError::item(
                    index,
                    invalid_request("batched neighbor requests must share one interface"),
                ));
            }
            let cache_key = NeighborCacheKey::from(&item.request);
            if let Some(mac_address) = self
                .state
                .lookup_with_clock(&cache_key, self.clock)
                .map_err(|error| BatchError::item(index, error))?
            {
                outcomes[index] = Some(BatchOutcome::Resolved {
                    mac_address,
                    attempts: 0,
                    cache_hit: true,
                    observed_at: None,
                    started_at: Some(now),
                    resolved_at: now,
                });
                continue;
            }
            let request_bytes = build_request_frame(&item.request)
                .map_err(|error| BatchError::item(index, error))?;
            if item
                .host_budget
                .is_some_and(|budget| budget.is_expired_before_start(now))
            {
                outcomes[index] = Some(BatchOutcome::HostExpired {
                    completed_attempts: 0,
                    started_at: None,
                });
                continue;
            }
            slots.push(PendingSlot {
                output_index: index,
                reply_key: ReplyIndexKey::from_request(&item.request),
                request: item.request.clone(),
                cache_key,
                request_bytes,
                host_budget: item.host_budget,
                host_deadline: match item.host_budget {
                    Some(HostBudget::Deadline(hd)) => Some(hd),
                    _ => None,
                },
                started_at: None,
                attempts: 0,
                completed_attempts: 0,
                last_attempt_ended_at: None,
                state: SlotState::Pending,
            });
        }

        if slots.is_empty() {
            return Ok(BatchResolution {
                outcomes: outcomes
                    .into_iter()
                    .map(|outcome| outcome.expect("every item was resolved or expired"))
                    .collect(),
                stats: crate::Stats::default(),
                last_sent_at: None,
                captured: Vec::new(),
                evidence_truncated: false,
            });
        }

        let anchor_index = slots[0].output_index;
        let anchor = slots[0].request.clone();
        let capture_request =
            capture::Request::new(interface.clone(), self.state.options.capture_limits());
        capture_request.validate().map_err(|error| {
            BatchError::item(
                anchor_index,
                map_io_error(&anchor, "validating capture request", error),
            )
        })?;

        let started = self.clock.now();
        let mut capture = self
            .capture
            .arm_capture(&capture_request, deadline)
            .map_err(|error| {
                BatchError::item(anchor_index, map_io_error(&anchor, "arming capture", error))
            })?;

        let primary = self.exchange_batch(
            &anchor,
            anchor_index,
            &mut slots,
            options,
            pacing_interval,
            &mut capture,
            deadline,
        );
        let cleanup = capture.shutdown();
        let statistics = capture.stats();
        let exchange = match (primary, cleanup) {
            (Ok(exchange), Ok(())) => exchange,
            (Err(error), Ok(())) => return Err(error),
            (Ok(exchange), Err(cleanup)) => {
                return Err(BatchError::item(
                    anchor_index,
                    Error::Cleanup {
                        interface: anchor.interface.name.clone(),
                        target: anchor.target,
                        attempts: u32::try_from(exchange.total_sent).unwrap_or(u32::MAX),
                        source: cleanup,
                    },
                ));
            }
            (Err(operation), Err(cleanup)) => {
                return Err(BatchError {
                    item_index: operation.item_index.or(Some(anchor_index)),
                    source: Box::new(Error::OperationAndCleanup {
                        interface: anchor.interface.name.clone(),
                        target: operation.source.target().unwrap_or(anchor.target),
                        operation: operation.source,
                        cleanup,
                    }),
                });
            }
        };

        statistics.validate().map_err(|error| {
            BatchError::item(
                anchor_index,
                map_io_error(&anchor, "validating capture statistics", error),
            )
        })?;
        if let Some(error) = statistics.evidence_loss_error() {
            return Err(BatchError::item(
                anchor_index,
                map_io_error(&anchor, "checking capture completeness", error),
            ));
        }

        let finished_at = self.clock.now();
        let elapsed = finished_at.saturating_duration_since(started);
        for slot in slots {
            let outcome = match slot.state {
                SlotState::Resolved {
                    mac_address,
                    observed_at,
                    resolved_at,
                } => BatchOutcome::Resolved {
                    mac_address,
                    attempts: slot.attempts,
                    cache_hit: false,
                    observed_at,
                    started_at: slot.started_at,
                    resolved_at,
                },
                SlotState::HostExpired => BatchOutcome::HostExpired {
                    completed_attempts: slot.completed_attempts,
                    started_at: slot.started_at,
                },
                SlotState::Pending => BatchOutcome::Silent {
                    attempts: slot.attempts,
                    request_bytes: slot.request_bytes.len(),
                    started_at: slot.started_at,
                    completed_at: slot.last_attempt_ended_at.unwrap_or(finished_at),
                },
            };
            outcomes[slot.output_index] = Some(outcome);
        }

        let stats = crate::Stats {
            packets_attempted: exchange.total_sent,
            packets_completed: exchange.total_sent,
            bytes: exchange.total_sent_bytes,
            elapsed,
            capture: statistics,
        };

        Ok(BatchResolution {
            outcomes: outcomes
                .into_iter()
                .map(|outcome| outcome.expect("every batch item has an outcome"))
                .collect(),
            stats,
            last_sent_at: exchange.last_sent_at,
            captured: exchange.captured,
            evidence_truncated: exchange.evidence_truncated,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal batch coordinator exchange state"
    )]
    fn exchange_batch<S: Session>(
        &self,
        anchor: &Request,
        anchor_index: usize,
        slots: &mut [PendingSlot],
        options: BatchOptions,
        pacing_interval: Duration,
        capture: &mut S,
        deadline: &Deadline,
    ) -> Result<BatchExchangeOutcome, BatchError> {
        let cancellation = deadline.cancellation().cloned();
        let Ok(ready) = deadline.for_wait(self.state.options.attempt_timeout) else {
            return Ok(BatchExchangeOutcome {
                total_sent: 0,
                total_sent_bytes: 0,
                last_sent_at: None,
                captured: Vec::new(),
                evidence_truncated: false,
            });
        };
        capture.wait_ready(&ready).map_err(|error| {
            BatchError::item(
                anchor_index,
                map_io_error(anchor, "waiting for capture readiness", error),
            )
        })?;
        let mut evidence = EvidenceBuffer::new(&self.state.options);
        self.drain_pre_request(anchor, capture, &mut evidence, &cancellation)
            .map_err(|error| BatchError::item(anchor_index, error))?;

        let mut total_sent = 0_u64;
        let mut total_sent_bytes = 0_u64;
        let mut last_sent_at: Option<Instant> = None;
        let mut next_send_at: Option<Instant> = None;
        let mut deadline_exhausted = false;
        let max_in_flight = options
            .max_in_flight
            .min(self.state.options.max_capture_queue_frames);
        let burst_limit = BURST_POLL_INTERVAL.min(max_in_flight);

        for _round in 1..=options.max_attempts {
            if deadline_exhausted || deadline.live_remaining().is_err() {
                break;
            }
            let now = self.clock.now();
            let mut to_send = VecDeque::new();
            for (slot_idx, slot) in slots.iter_mut().enumerate() {
                if !matches!(slot.state, SlotState::Pending) {
                    continue;
                }
                if slot.host_deadline.is_some_and(|hd| now >= hd) {
                    slot.state = SlotState::HostExpired;
                    continue;
                }
                to_send.push_back(slot_idx);
            }
            if to_send.is_empty() {
                break;
            }

            let mut in_flight: HashMap<usize, InFlight> = HashMap::new();
            let mut in_flight_deadlines: BTreeSet<(Instant, usize)> = BTreeSet::new();
            let mut active_index: HashMap<ReplyIndexKey, Vec<usize>> = HashMap::new();

            while !to_send.is_empty() || !in_flight.is_empty() {
                if let Err(cancelled) = deadline.check_cancelled() {
                    return Err(BatchError::item(
                        anchor_index,
                        spent_io_error(
                            anchor,
                            "waiting for discovery response",
                            cancelled.into(),
                            evidence.spent(u32::try_from(total_sent).unwrap_or(u32::MAX)),
                        ),
                    ));
                }
                if deadline.live_remaining().is_err() {
                    deadline_exhausted = true;
                    break;
                }

                let now = self.clock.now();
                expire_due(
                    slots,
                    &mut in_flight,
                    &mut in_flight_deadlines,
                    &mut active_index,
                    now,
                    now,
                );

                let mut burst_sent = 0_usize;
                while in_flight.len() < max_in_flight && !to_send.is_empty() {
                    let now = self.clock.now();
                    if next_send_at.is_some_and(|next| now < next) {
                        break;
                    }
                    let Some(slot_idx) = to_send.pop_front() else {
                        break;
                    };
                    let slot = &mut slots[slot_idx];
                    if !matches!(slot.state, SlotState::Pending) {
                        continue;
                    }
                    let effective_host_deadline = slot
                        .host_deadline
                        .or_else(|| slot.host_budget.and_then(|budget| budget.resolve_at(now)));
                    if effective_host_deadline.is_some_and(|hd| now >= hd) {
                        slot.state = SlotState::HostExpired;
                        continue;
                    }
                    let mut budget = self.state.options.attempt_timeout;
                    if let Some(hd) = effective_host_deadline {
                        let remaining = hd.saturating_duration_since(now);
                        if remaining.is_zero() {
                            slot.state = SlotState::HostExpired;
                            continue;
                        }
                        budget = budget.min(remaining);
                    }
                    let Ok(attempt_budget) = deadline.bounded_timeout(budget) else {
                        deadline_exhausted = true;
                        break;
                    };
                    let attempt_deadline = now.checked_add(attempt_budget).ok_or_else(|| {
                        BatchError::item(
                            slot.output_index,
                            invalid_options("attempt deadline overflowed".to_owned()),
                        )
                    })?;
                    if deadline.live_remaining().is_err() {
                        deadline_exhausted = true;
                        break;
                    }

                    let decision = discovery_decision(&slot.request);
                    let route = transmit::Route {
                        decision: &decision,
                        mode: Mode::Layer2,
                        lookup_destination: None,
                    };
                    let frame =
                        Layer2Frame::try_new(&slot.request_bytes, route).map_err(|error| {
                            BatchError::item(
                                slot.output_index,
                                map_io_error(&slot.request, "constructing discovery frame", error),
                            )
                        })?;
                    let report = self
                        .transmit
                        .send(transmit::Outbound::Layer2(frame))
                        .map_err(|error| {
                            BatchError::item(
                                slot.output_index,
                                map_io_error(&slot.request, "sending discovery request", error),
                            )
                        })?;
                    validate_neighbor_send(&slot.request, &slot.request_bytes, &report)
                        .map_err(|error| BatchError::item(slot.output_index, error))?;
                    let freshness_marker = report.timing().freshness_marker().monotonic();

                    if slot.started_at.is_none() {
                        slot.started_at = Some(now);
                        if slot.host_deadline.is_none() {
                            slot.host_deadline = effective_host_deadline;
                        }
                    }

                    slot.attempts = slot.attempts.saturating_add(1);
                    slot.last_attempt_ended_at = None;
                    total_sent = total_sent.saturating_add(1);
                    total_sent_bytes =
                        total_sent_bytes.saturating_add(slot.request_bytes.len() as u64);
                    last_sent_at = Some(now);
                    if !pacing_interval.is_zero() {
                        next_send_at = now.checked_add(pacing_interval);
                    }

                    in_flight.insert(
                        slot_idx,
                        InFlight {
                            freshness_marker,
                            attempt_deadline,
                        },
                    );
                    in_flight_deadlines.insert((attempt_deadline, slot_idx));
                    active_index
                        .entry(slot.reply_key.clone())
                        .or_default()
                        .push(slot_idx);

                    burst_sent += 1;
                    if !pacing_interval.is_zero() || burst_sent >= burst_limit {
                        break;
                    }
                }

                if deadline_exhausted {
                    break;
                }
                if to_send.is_empty() && in_flight.is_empty() {
                    break;
                }

                let now = self.clock.now();
                let can_send_now = !to_send.is_empty()
                    && in_flight.len() < max_in_flight
                    && next_send_at.is_none_or(|next| now >= next);
                if can_send_now {
                    self.drain_queued(
                        anchor,
                        anchor_index,
                        slots,
                        &mut in_flight,
                        &mut in_flight_deadlines,
                        &mut active_index,
                        capture,
                        &mut evidence,
                        &cancellation,
                        total_sent,
                    )?;
                    continue;
                }

                let earliest_expiry = in_flight_deadlines.first().map(|(d, _)| *d);
                let send_wait = if !to_send.is_empty() && in_flight.len() < max_in_flight {
                    next_send_at
                } else {
                    None
                };
                let wait_until = match (earliest_expiry, send_wait) {
                    (Some(a), Some(b)) => a.min(b),
                    (Some(a), None) => a,
                    (None, Some(b)) => b,
                    (None, None) => break,
                };

                let wait_duration = wait_until.saturating_duration_since(now);
                let got_frame = if wait_duration.is_zero() {
                    self.poll_once(
                        anchor,
                        anchor_index,
                        slots,
                        &mut in_flight,
                        &mut in_flight_deadlines,
                        &mut active_index,
                        capture,
                        &mut evidence,
                        &Deadline::immediate(cancellation.clone()),
                        total_sent,
                    )?
                } else {
                    let clock = self.clock.clone();
                    let wait = Deadline::with_time_source(wait_duration, move || clock.now())
                        .with_cancellation(cancellation.clone())
                        .with_parent(Some(Arc::new(deadline.clone())));
                    self.poll_once(
                        anchor,
                        anchor_index,
                        slots,
                        &mut in_flight,
                        &mut in_flight_deadlines,
                        &mut active_index,
                        capture,
                        &mut evidence,
                        &wait,
                        total_sent,
                    )?
                };

                if got_frame {
                    if !to_send.is_empty() || !in_flight.is_empty() {
                        self.drain_queued(
                            anchor,
                            anchor_index,
                            slots,
                            &mut in_flight,
                            &mut in_flight_deadlines,
                            &mut active_index,
                            capture,
                            &mut evidence,
                            &cancellation,
                            total_sent,
                        )?;
                    }
                } else {
                    if let Err(cancelled) = deadline.check_cancelled() {
                        return Err(BatchError::item(
                            anchor_index,
                            spent_io_error(
                                anchor,
                                "waiting for discovery response",
                                cancelled.into(),
                                evidence.spent(u32::try_from(total_sent).unwrap_or(u32::MAX)),
                            ),
                        ));
                    }
                    if deadline.live_remaining().is_err() {
                        deadline_exhausted = true;
                        break;
                    }
                    let after = self.clock.now();
                    if after < wait_until {
                        if send_wait == Some(wait_until) {
                            let remaining = wait_until.saturating_duration_since(after);
                            if !remaining.is_zero()
                                && let Err(error) = self.clock.sleep(remaining, deadline)
                            {
                                if let Err(cancelled) = deadline.check_cancelled() {
                                    return Err(BatchError::item(
                                        anchor_index,
                                        spent_io_error(
                                            anchor,
                                            "pacing discovery requests",
                                            cancelled.into(),
                                            evidence.spent(
                                                u32::try_from(total_sent).unwrap_or(u32::MAX),
                                            ),
                                        ),
                                    ));
                                }
                                if deadline.live_remaining().is_err() {
                                    deadline_exhausted = true;
                                    break;
                                }
                                return Err(BatchError::item(
                                    anchor_index,
                                    Error::Resolution {
                                        interface: anchor.interface.name.clone(),
                                        target: anchor.target,
                                        message: format!(
                                            "pacing discovery requests failed: {error}"
                                        ),
                                    },
                                ));
                            }
                        } else {
                            // A capture that returns early ends the attempts due by
                            // `wait_until`, as the single-target resolver does.
                            expire_due(
                                slots,
                                &mut in_flight,
                                &mut in_flight_deadlines,
                                &mut active_index,
                                wait_until,
                                after,
                            );
                        }
                    }
                }
            }
        }

        if let Err(cancelled) = deadline.check_cancelled() {
            return Err(BatchError::item(
                anchor_index,
                spent_io_error(
                    anchor,
                    "waiting for discovery response",
                    cancelled.into(),
                    evidence.spent(u32::try_from(total_sent).unwrap_or(u32::MAX)),
                ),
            ));
        }

        let (captured, evidence_truncated) = evidence.into_evidence();
        Ok(BatchExchangeOutcome {
            total_sent,
            total_sent_bytes,
            last_sent_at,
            captured,
            evidence_truncated,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal batch coordinator poll state"
    )]
    fn drain_queued<S: Session>(
        &self,
        anchor: &Request,
        anchor_index: usize,
        slots: &mut [PendingSlot],
        in_flight: &mut HashMap<usize, InFlight>,
        in_flight_deadlines: &mut BTreeSet<(Instant, usize)>,
        active_index: &mut HashMap<ReplyIndexKey, Vec<usize>>,
        capture: &mut S,
        evidence: &mut EvidenceBuffer,
        cancellation: &Option<packetcraftr_core::budget::Cancellation>,
        total_sent: u64,
    ) -> Result<(), BatchError> {
        let queued = Deadline::immediate(cancellation.clone());
        for _ in 0..self.state.options.max_capture_queue_frames {
            if !self.poll_once(
                anchor,
                anchor_index,
                slots,
                in_flight,
                in_flight_deadlines,
                active_index,
                capture,
                evidence,
                &queued,
                total_sent,
            )? {
                break;
            }
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal batch coordinator poll state"
    )]
    fn poll_once<S: Session>(
        &self,
        anchor: &Request,
        anchor_index: usize,
        slots: &mut [PendingSlot],
        in_flight: &mut HashMap<usize, InFlight>,
        in_flight_deadlines: &mut BTreeSet<(Instant, usize)>,
        active_index: &mut HashMap<ReplyIndexKey, Vec<usize>>,
        capture: &mut S,
        evidence: &mut EvidenceBuffer,
        wait: &Deadline,
        total_sent: u64,
    ) -> Result<bool, BatchError> {
        let captured_frame = match capture.next_captured_frame(wait) {
            Ok(captured_frame) => captured_frame,
            Err(source) => {
                return Err(BatchError::item(
                    anchor_index,
                    spent_io_error(
                        anchor,
                        "receiving discovery response",
                        source,
                        evidence.take_spent(u32::try_from(total_sent).unwrap_or(u32::MAX)),
                    ),
                ));
            }
        };
        let Some(captured_frame) = captured_frame else {
            return Ok(false);
        };
        let capture::Captured {
            frame, received_at, ..
        } = captured_frame;
        validate_captured_frame(anchor, &frame, self.state.options.snap_length)
            .map_err(|error| BatchError::item(anchor_index, error))?;
        let Some(received_at) = received_at else {
            evidence.retain(frame);
            return Ok(true);
        };
        let Some(reply_key) = extract_reply_index_key(&frame, anchor.interface.index) else {
            evidence.retain(frame);
            return Ok(true);
        };
        let Some(candidates) = active_index.get(&reply_key).cloned() else {
            evidence.retain(frame);
            return Ok(true);
        };
        let mut matched = false;
        for slot_idx in candidates {
            let Some(&entry) = in_flight.get(&slot_idx) else {
                continue;
            };
            if received_at < entry.freshness_marker || received_at > entry.attempt_deadline {
                continue;
            }
            let Some(mac_address) = match_neighbor_response(&slots[slot_idx].request, &frame)
            else {
                continue;
            };
            matched = true;
            self.state
                .remember_with_clock(mac_address, slots[slot_idx].cache_key.clone(), self.clock)
                .map_err(|error| BatchError::item(slots[slot_idx].output_index, error))?;
            slots[slot_idx].state = SlotState::Resolved {
                mac_address,
                observed_at: frame.timestamp,
                resolved_at: received_at,
            };
            remove_in_flight(
                slot_idx,
                entry.attempt_deadline,
                &slots[slot_idx].reply_key,
                in_flight,
                in_flight_deadlines,
                active_index,
            );
        }
        if matched {
            evidence.retain_matching(frame);
        } else {
            evidence.retain(frame);
        }
        Ok(true)
    }
}

fn expire_due(
    slots: &mut [PendingSlot],
    in_flight: &mut HashMap<usize, InFlight>,
    in_flight_deadlines: &mut BTreeSet<(Instant, usize)>,
    active_index: &mut HashMap<ReplyIndexKey, Vec<usize>>,
    cutoff: Instant,
    clock_now: Instant,
) {
    while let Some(&(attempt_deadline, slot_idx)) = in_flight_deadlines.first() {
        if attempt_deadline > cutoff {
            break;
        }
        in_flight_deadlines.pop_first();
        in_flight.remove(&slot_idx);
        remove_from_reply_index(active_index, &slots[slot_idx].reply_key, slot_idx);
        let slot = &mut slots[slot_idx];
        if matches!(slot.state, SlotState::Pending) {
            if slot.host_deadline.is_some_and(|hd| clock_now >= hd) {
                slot.state = SlotState::HostExpired;
            } else {
                slot.completed_attempts = slot.attempts;
                slot.last_attempt_ended_at = Some(clock_now);
            }
        }
    }
}

fn remove_in_flight(
    slot_idx: usize,
    attempt_deadline: Instant,
    reply_key: &ReplyIndexKey,
    in_flight: &mut HashMap<usize, InFlight>,
    in_flight_deadlines: &mut BTreeSet<(Instant, usize)>,
    active_index: &mut HashMap<ReplyIndexKey, Vec<usize>>,
) {
    in_flight.remove(&slot_idx);
    in_flight_deadlines.remove(&(attempt_deadline, slot_idx));
    remove_from_reply_index(active_index, reply_key, slot_idx);
}

fn remove_from_reply_index(
    active_index: &mut HashMap<ReplyIndexKey, Vec<usize>>,
    reply_key: &ReplyIndexKey,
    slot_idx: usize,
) {
    if let Some(entries) = active_index.get_mut(reply_key) {
        entries.retain(|&idx| idx != slot_idx);
        if entries.is_empty() {
            active_index.remove(reply_key);
        }
    }
}
