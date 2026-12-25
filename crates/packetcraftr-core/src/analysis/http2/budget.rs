// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Collector-wide resource counters and the per-call context that enforces them.

use super::model::{BodyChunk, Connection, Event, Frame, Issue, Message, Startup, Status, Summary};
use super::{Error, Limits};
use crate::analysis::application::{self, Retained};
use crate::analysis::provenance::SourceSet;
use crate::budget::Deadline;
use crate::error::BoundaryError;

pub(crate) const EVENT_OVERHEAD: usize = 256;
pub(crate) const ISSUE_OVERHEAD: usize = 192;
pub(crate) const MESSAGE_OVERHEAD: usize = 512;
pub(crate) const HEADER_OVERHEAD: usize = 48;
pub(crate) const STREAM_OVERHEAD: usize = 512;
pub(crate) const CLOSED_STREAM_OVERHEAD: usize = 96;
pub(crate) const DIR_OVERHEAD: usize = 1024;
pub(crate) const SET_OVERHEAD: usize = 64;
pub(crate) const SPAN_OVERHEAD: usize = 24;
pub(crate) const ORIGIN_ENTRY_OVERHEAD: usize = 96;
pub(crate) const PENDING_OVERHEAD: usize = 160;
pub(crate) const OFFER_OVERHEAD: usize = 384;
const OFFER_SETTING_OVERHEAD: usize = 24;
pub(crate) const PING_ENTRY_OVERHEAD: usize = 64;
// Two historical directional debts, stream key, and map-node overhead.
pub(crate) const CLOSED_CREDIT_OVERHEAD: usize = 160;
pub(crate) const PRELUDE_HEADER_OVERHEAD: usize =
    crate::protocol::application::http::MAX_HEADERS * HEADER_OVERHEAD * 4;
pub(crate) const PRELUDE_BODY_RESERVE: usize = 4
    * (crate::protocol::application::http::MAX_HEADER_BYTES
        + crate::protocol::application::http::MAX_START_LINE)
    + crate::protocol::application::http::MAX_HEADERS * HEADER_OVERHEAD * 2;

/// What one retained source set costs.
pub(crate) fn set_cost(set: &SourceSet) -> usize {
    SET_OVERHEAD + set.frames().len() * SPAN_OVERHEAD
}

/// What one pending settings offer costs while its values occupy `capacity` slots.
pub(crate) fn offer_cost(capacity: usize) -> usize {
    OFFER_OVERHEAD + capacity * OFFER_SETTING_OVERHEAD
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Charge {
    bytes: usize,
    spans: usize,
}

impl Charge {
    pub(crate) fn bytes(self) -> usize {
        self.bytes
    }
}

pub(crate) struct Budget {
    live: usize,
    retained: Retained,
    spans: usize,
    frames: u64,
    streams: u64,
    messages: u64,
    summary: Summary,
}

impl Budget {
    pub(crate) fn new(limits: application::Limits) -> Self {
        Self {
            live: 0,
            retained: Retained::new(limits),
            spans: 0,
            frames: 0,
            streams: 0,
            messages: 0,
            summary: Summary::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn live(&self) -> usize {
        self.live
    }

    pub(crate) fn into_summary(self) -> Summary {
        self.summary
    }
}

pub(crate) type BodySink = Box<dyn FnMut(BodyChunk<'_>) -> Result<(), BoundaryError>>;

pub(crate) struct Context<'a> {
    pub limits: &'a Limits,
    pub app: &'a application::Limits,
    pub deadline: Option<&'a Deadline>,
    pub budget: &'a mut Budget,
    pub out: &'a mut Vec<Event>,
    pub body_sink: Option<&'a mut BodySink>,
}

impl Context<'_> {
    pub(crate) fn has_body_sink(&self) -> bool {
        self.body_sink.is_some()
    }

    pub(crate) fn emit_body(&mut self, chunk: BodyChunk<'_>) -> Result<(), Error> {
        if let Some(sink) = self.body_sink.as_deref_mut() {
            sink(chunk).map_err(Error::Output)?;
        }
        Ok(())
    }

    pub(crate) fn check_deadline(&self) -> Result<(), Error> {
        if let Some(deadline) = self.deadline {
            deadline.enforce()?;
        }
        Ok(())
    }

    pub(crate) fn with_scratch<T, E>(
        &mut self,
        bytes: usize,
        f: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<Error>,
    {
        self.reserve_scratch(bytes)?;
        let result = f(self);
        match self.release_scratch(bytes) {
            Ok(()) => result,
            Err(release_error) => match result {
                Ok(_) => Err(release_error.into()),
                Err(error) => Err(error),
            },
        }
    }

    fn reserve_scratch(&mut self, bytes: usize) -> Result<(), Error> {
        let next = self.budget.live.saturating_add(bytes);
        self.app.check_buffer(next)?;
        self.budget.live = next;
        Ok(())
    }

    fn release_scratch(&mut self, bytes: usize) -> Result<(), Error> {
        self.budget.live = self
            .budget
            .live
            .checked_sub(bytes)
            .ok_or(Error::Invariant("live accounting underflow"))?;
        Ok(())
    }

    pub(crate) fn charge_retained(&mut self, bytes: usize) -> Result<(), Error> {
        self.budget.retained.charge(bytes)?;
        Ok(())
    }

    fn charge_sources(&mut self, set: &SourceSet) -> Result<(), Error> {
        let previous = self.budget.spans;
        self.charge_spans(set.frames().len())?;
        if let Err(error) = self.reserve_scratch(set_cost(set)) {
            self.budget.spans = previous;
            return Err(error);
        }
        Ok(())
    }

    fn charge_spans(&mut self, frames: usize) -> Result<(), Error> {
        let next = self.budget.spans.saturating_add(frames);
        self.app.check_source_spans(next)?;
        self.budget.spans = next;
        Ok(())
    }

    fn release_spans(&mut self, frames: usize) -> Result<(), Error> {
        self.budget.spans = self
            .budget
            .spans
            .checked_sub(frames)
            .ok_or(Error::Invariant("span underflow"))?;
        Ok(())
    }

    pub(crate) fn charge(&mut self, owner: &mut Charge, bytes: usize) -> Result<(), Error> {
        self.reserve_scratch(bytes)?;
        owner.bytes += bytes;
        Ok(())
    }

    pub(crate) fn release(&mut self, owner: &mut Charge, bytes: usize) -> Result<(), Error> {
        owner.bytes = owner
            .bytes
            .checked_sub(bytes)
            .ok_or(Error::Invariant("owner charge underflow"))?;
        self.release_scratch(bytes)
    }

    pub(crate) fn track(&mut self, owner: &mut Charge, set: &SourceSet) -> Result<(), Error> {
        self.charge_sources(set)?;
        owner.spans += set.frames().len();
        owner.bytes += set_cost(set);
        Ok(())
    }

    pub(crate) fn untrack(&mut self, owner: &mut Charge, set: &SourceSet) -> Result<(), Error> {
        let frames = set.frames().len();
        owner.spans = owner
            .spans
            .checked_sub(frames)
            .ok_or(Error::Invariant("owner span underflow"))?;
        self.release_spans(frames)?;
        self.release(owner, set_cost(set))
    }

    pub(crate) fn release_all(&mut self, owner: &mut Charge) -> Result<(), Error> {
        let Charge { bytes, spans } = std::mem::take(owner);
        self.release_spans(spans)?;
        self.release_scratch(bytes)
    }

    pub(crate) fn check_frames(&mut self) -> Result<(), Error> {
        if self.budget.frames >= self.limits.max_frames {
            return Err(application::Error::Limit {
                field: "max_frames",
                limit: self.limits.max_frames as usize,
            }
            .into());
        }
        self.budget.frames += 1;
        self.budget.summary.frames += 1;
        Ok(())
    }

    pub(crate) fn check_streams(&mut self) -> Result<(), Error> {
        if self.budget.streams >= self.limits.max_streams as u64 {
            return Err(application::Error::Limit {
                field: "max_streams",
                limit: self.limits.max_streams,
            }
            .into());
        }
        self.budget.streams += 1;
        self.budget.summary.streams += 1;
        Ok(())
    }

    pub(crate) fn check_messages(&mut self) -> Result<u64, Error> {
        self.app.check_messages(self.budget.messages as usize)?;
        self.budget.messages += 1;
        Ok(self.budget.messages)
    }

    pub(crate) fn message(&mut self, message: Message) {
        let summary = &mut self.budget.summary;
        summary.messages += 1;
        match message.status {
            Status::Complete => summary.complete_messages += 1,
            Status::Malformed => summary.malformed_messages += 1,
            Status::Limit => summary.limited_messages += 1,
            _ => summary.incomplete_messages += 1,
        }
        self.out.push(Event::Message(Box::new(message)));
    }

    pub(crate) fn frame(&mut self, frame: Frame) {
        self.out.push(Event::Frame(Box::new(frame)));
    }

    pub(crate) fn issue(&mut self, issue: Issue) {
        self.budget.summary.issues += 1;
        self.out.push(Event::Issue(issue));
    }

    pub(crate) fn connection(&mut self, connection: Connection) {
        let summary = &mut self.budget.summary;
        summary.connections += 1;
        match connection.startup {
            Startup::PriorKnowledge => summary.prior_knowledge_connections += 1,
            Startup::H2c => summary.upgraded_connections += 1,
            Startup::Unknown => summary.unsupported_connections += 1,
        }
        self.out.push(Event::Connection(Box::new(connection)));
    }
}
