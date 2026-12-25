// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock},
    time::Duration,
};

use crate::{
    Error,
    capture::{Captured, Limits, OverflowPolicy, Stats, WakeupSignal},
};

use super::NativeCaptureStats;

pub(super) struct CaptureQueue {
    state: Mutex<CaptureState>,
    changed: Condvar,
    group_wakeup: OnceLock<Arc<WakeupSignal>>,
    limits: Limits,
}

impl CaptureQueue {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            state: Mutex::new(CaptureState::default()),
            changed: Condvar::new(),
            group_wakeup: OnceLock::new(),
            limits,
        }
    }

    pub(super) fn attach_group_wakeup(&self, signal: Arc<WakeupSignal>) -> bool {
        match self.group_wakeup.set(Arc::clone(&signal)) {
            Ok(()) => true,
            Err(_) => self
                .group_wakeup
                .get()
                .is_some_and(|existing| Arc::ptr_eq(existing, &signal)),
        }
    }

    fn notify_group(&self) {
        if let Some(signal) = self.group_wakeup.get() {
            signal.notify();
        }
    }

    /// Recover poisoned locks: mutations commit atomically with no cross-field
    /// invariant.
    pub(super) fn lock(&self) -> MutexGuard<'_, CaptureState> {
        crate::workers::lock(&self.state)
    }

    pub(super) fn wait_timeout<'a>(
        &self,
        state: MutexGuard<'a, CaptureState>,
        timeout: Duration,
    ) -> MutexGuard<'a, CaptureState> {
        self.changed
            .wait_timeout(state, timeout)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
    }

    pub(super) fn set_ready(&self) {
        let mut state = self.lock();
        state.ready = true;
        drop(state);
        self.changed.notify_all();
    }

    pub(super) fn set_error(&self, error: Error) {
        let mut state = self.lock();
        if state.error.is_none() {
            state.error = Some(error);
        }
        state.closed = true;
        drop(state);
        self.changed.notify_all();
        self.notify_group();
    }

    pub(super) fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        drop(state);
        self.changed.notify_all();
        self.notify_group();
    }

    pub(super) fn mark_final_statistics(&self) {
        self.lock().final_statistics = true;
    }

    pub(super) fn enqueue(&self, captured: Captured) -> Result<(), Error> {
        let mut state = self.lock();
        let frame_bytes = captured.frame.bytes().len();
        let mut statistics = state.statistics;
        let eviction = if self.admits(state.queue.len(), state.queued_bytes, frame_bytes) {
            Eviction::none(state.queued_bytes)
        } else {
            match self.limits.overflow_policy {
                OverflowPolicy::Fail => {
                    record_overflow(&mut statistics, 1, frame_bytes as u64)?;
                    state.statistics = statistics;
                    return Err(Error::CaptureQueueOverflow {
                        dropped_frames: statistics.dropped_frames,
                        dropped_bytes: statistics.dropped_bytes,
                        overflow_events: statistics.overflow_events,
                    });
                }
                OverflowPolicy::DropNewest => {
                    record_overflow(&mut statistics, 1, frame_bytes as u64)?;
                    state.statistics = statistics;
                    return Ok(());
                }
                OverflowPolicy::DropOldest => {
                    let Some(eviction) = self.plan_eviction(&state, frame_bytes)? else {
                        record_overflow(&mut statistics, 1, frame_bytes as u64)?;
                        state.statistics = statistics;
                        return Ok(());
                    };
                    record_overflow(
                        &mut statistics,
                        eviction.frames as u64,
                        eviction.bytes as u64,
                    )?;
                    eviction
                }
            }
        };
        let queued_bytes = eviction
            .retained_bytes
            .checked_add(frame_bytes)
            .ok_or_else(|| accounting_error("native capture queue byte accounting overflowed"))?;
        record_received(&mut statistics, frame_bytes as u64)?;
        for _ in 0..eviction.frames {
            state.queue.pop_front();
        }
        state.queued_bytes = queued_bytes;
        state.statistics = statistics;
        state.queue.push_back(captured);
        drop(state);
        self.changed.notify_one();
        self.notify_group();
        Ok(())
    }

    fn admits(&self, frames: usize, queued_bytes: usize, frame_bytes: usize) -> bool {
        frames < self.limits.max_frames
            && queued_bytes
                .checked_add(frame_bytes)
                .is_some_and(|bytes| bytes <= self.limits.max_bytes)
    }

    fn plan_eviction(
        &self,
        state: &CaptureState,
        frame_bytes: usize,
    ) -> Result<Option<Eviction>, Error> {
        let mut eviction = Eviction::none(state.queued_bytes);
        let mut retained_frames = state.queue.len();
        for dropped in &state.queue {
            if self.admits(retained_frames, eviction.retained_bytes, frame_bytes) {
                break;
            }
            let bytes = dropped.frame.bytes().len();
            retained_frames = retained_frames.saturating_sub(1);
            eviction.retained_bytes = eviction
                .retained_bytes
                .checked_sub(bytes)
                .ok_or_else(|| accounting_error(QUEUED_BYTES_UNDERFLOW))?;
            eviction.frames = eviction.frames.saturating_add(1);
            eviction.bytes = eviction.bytes.checked_add(bytes).ok_or_else(|| {
                accounting_error("native capture dropped-byte accounting overflowed")
            })?;
        }
        Ok(self
            .admits(retained_frames, eviction.retained_bytes, frame_bytes)
            .then_some(eviction))
    }

    pub(super) fn add_native_drop_deltas(
        &self,
        previous: NativeCaptureStats,
        current: NativeCaptureStats,
    ) -> Result<(), Error> {
        let capture_drop_delta = current
            .capture_dropped_frames
            .wrapping_sub(previous.capture_dropped_frames) as u64;
        let network_drop_delta = current
            .network_dropped_frames
            .wrapping_sub(previous.network_dropped_frames) as u64;
        let interface_drop_delta = current
            .interface_dropped_frames
            .wrapping_sub(previous.interface_dropped_frames)
            as u64;
        let total_drop_delta = capture_drop_delta
            .checked_add(network_drop_delta)
            .and_then(|total| total.checked_add(interface_drop_delta))
            .ok_or_else(|| Error::InvalidCaptureStatistics {
                message: "native receiver drop delta overflowed".to_owned(),
            })?;
        if total_drop_delta == 0 {
            return Ok(());
        }
        let mut state = self.lock();
        let mut statistics = state.statistics;
        increment(
            &mut statistics.dropped_frames,
            total_drop_delta,
            "dropped frames",
        )?;
        increment(
            &mut statistics.receiver_dropped_frames,
            total_drop_delta,
            "receiver-dropped frames",
        )?;
        state.statistics = statistics;
        Ok(())
    }
}

struct Eviction {
    frames: usize,
    bytes: usize,
    retained_bytes: usize,
}

impl Eviction {
    const fn none(retained_bytes: usize) -> Self {
        Self {
            frames: 0,
            bytes: 0,
            retained_bytes,
        }
    }
}

#[derive(Default)]
pub(super) struct CaptureState {
    pub(super) ready: bool,
    pub(super) closed: bool,
    pub(super) error_observed: bool,
    pub(super) error: Option<Error>,
    pub(super) queue: VecDeque<Captured>,
    queued_bytes: usize,
    pub(super) statistics: Stats,
    pub(super) final_statistics: bool,
}

impl CaptureState {
    pub(super) fn pop_front(&mut self) -> Result<Option<Captured>, Error> {
        let Some(front) = self.queue.front() else {
            return Ok(None);
        };
        self.queued_bytes = self
            .queued_bytes
            .checked_sub(front.frame.bytes().len())
            .ok_or_else(|| accounting_error(QUEUED_BYTES_UNDERFLOW))?;
        Ok(self.queue.pop_front())
    }
}

const QUEUED_BYTES_UNDERFLOW: &str = "native capture queue byte accounting underflowed";

fn accounting_error(message: &str) -> Error {
    Error::InvalidCaptureStatistics {
        message: message.to_owned(),
    }
}

fn record_overflow(
    statistics: &mut Stats,
    dropped_frames: u64,
    dropped_bytes: u64,
) -> Result<(), Error> {
    increment(&mut statistics.overflow_events, 1, "overflow events")?;
    increment(
        &mut statistics.dropped_frames,
        dropped_frames,
        "dropped frames",
    )?;
    increment(
        &mut statistics.dropped_bytes,
        dropped_bytes,
        "dropped bytes",
    )
}

fn record_received(statistics: &mut Stats, received_bytes: u64) -> Result<(), Error> {
    increment(&mut statistics.received_frames, 1, "received frames")?;
    increment(
        &mut statistics.received_bytes,
        received_bytes,
        "received bytes",
    )
}

fn increment(counter: &mut u64, value: u64, label: &str) -> Result<(), Error> {
    *counter = counter
        .checked_add(value)
        .ok_or_else(|| Error::InvalidCaptureStatistics {
            message: format!("native capture {label} counter overflowed"),
        })?;
    Ok(())
}
