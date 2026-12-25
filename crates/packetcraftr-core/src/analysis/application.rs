// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Constraint, FrameRecord, ScopedFlowKey, TcpEventRecord,
    provenance::SourceSet,
    reassembly::tcp::{Event as TcpEvent, EvictionReason},
    scope::Definition,
};
use crate::error::{Classification, Classified, Kind};
use bytes::Bytes;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const MAX_BODY_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_messages: usize,
    /// Distinct transport streams the collector may track over the whole run;
    /// a closed stream still counts.
    pub max_streams: usize,
    pub max_buffer_bytes: usize,
    /// Cumulative byte charge for retained and emitted evidence over the
    /// run.
    pub max_retained_bytes: usize,
    pub max_source_spans: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_messages: 4096,
            max_streams: 1024,
            max_buffer_bytes: 16 * 1024 * 1024,
            max_retained_bytes: 64 * 1024 * 1024,
            max_source_spans: 16384,
        }
    }
}
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Analysis(#[from] super::Error),
    #[error(transparent)]
    Provenance(#[from] super::provenance::Error),
    #[error("application analysis exceeds {field}={limit}")]
    Limit { field: &'static str, limit: usize },
    #[error("application stream lacks physical source evidence at frame {number}")]
    Sources { number: u64 },
    #[error("{protocol:?} is not a supported TCP message protocol")]
    Protocol { protocol: String },
    #[error("application event output failed")]
    Output(#[source] crate::error::BoundaryError),
}
impl Classified for Error {
    fn classification(&self) -> Classification {
        match self {
            Self::Analysis(source) => source.classification(),
            Self::Provenance(source) => source.classification(),
            Self::Output(source) => source.classification(),
            Self::Protocol { .. } => Classification::new(
                crate::error::Code::AnalysisMessageProtocol,
                Kind::Usage,
                Some("select a protocol with stream_decode support in reference protocols"),
            ),
            Self::Limit { .. } => Classification::new(
                crate::error::Code::PolicyApplicationLimit,
                Kind::Policy,
                Some("raise a finite application-analysis limit or narrow the capture"),
            ),
            Self::Sources { .. } => Classification::new(
                crate::error::Code::InternalApplicationSources,
                Kind::Internal,
                Some("enable sourced analysis and preserve contributing transport frames"),
            ),
        }
    }

    fn causes(&self) -> Vec<String> {
        match self {
            Self::Analysis(source) => source.causes(),
            Self::Output(source) => source.as_causes(),
            error => crate::error::source_chain(error),
        }
    }
}
impl Limits {
    /// Rejects a zero limit and one above its fixed ceiling.
    pub fn validate(&self) -> Result<(), Error> {
        for (field, value, maximum) in [
            ("max_messages", self.max_messages, 100_000),
            ("max_streams", self.max_streams, 100_000),
            ("max_buffer_bytes", self.max_buffer_bytes, 256 * 1024 * 1024),
            (
                "max_retained_bytes",
                self.max_retained_bytes,
                256 * 1024 * 1024,
            ),
            ("max_source_spans", self.max_source_spans, 100_000),
        ] {
            super::error::check_ceiling(field, value as u64, maximum as u64)?;
        }
        Ok(())
    }

    /// Conservative expansion charge for one decoded object, counted against
    /// `max_retained_bytes`; name compression can expand past it.
    const fn decoded_charge(bytes: usize) -> usize {
        bytes.saturating_mul(32).saturating_add(4096)
    }

    /// Refuses a new stream once `tracked` streams already fill the limit.
    pub(crate) fn check_streams(&self, tracked: usize) -> Result<(), Error> {
        refuse_if(tracked >= self.max_streams, "max_streams", self.max_streams)
    }

    /// Refuses a new message once `seen` messages already fill the limit.
    pub(crate) fn check_messages(&self, seen: usize) -> Result<(), Error> {
        refuse_if(seen >= self.max_messages, "max_messages", self.max_messages)
    }

    pub(crate) fn check_buffer(&self, bytes: usize) -> Result<(), Error> {
        refuse_if(
            bytes > self.max_buffer_bytes,
            "max_buffer_bytes",
            self.max_buffer_bytes,
        )
    }

    pub(crate) fn check_source_spans(&self, spans: usize) -> Result<(), Error> {
        refuse_if(
            spans > self.max_source_spans,
            "max_source_spans",
            self.max_source_spans,
        )
    }

    fn check_retained(&self, total: usize) -> Result<(), Error> {
        refuse_if(
            total > self.max_retained_bytes,
            "max_retained_bytes",
            self.max_retained_bytes,
        )
    }
}

#[derive(Debug)]
pub(crate) struct Retained {
    total: usize,
    limits: Limits,
}

impl Retained {
    pub(crate) const fn new(limits: Limits) -> Self {
        Self { total: 0, limits }
    }

    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.charge_amount(Limits::decoded_charge(bytes))
    }

    pub(crate) fn charge_amount(&mut self, amount: usize) -> Result<(), Error> {
        let total = self.total.saturating_add(amount);
        self.limits.check_retained(total)?;
        self.total = total;
        Ok(())
    }
}

fn refuse_if(exceeded: bool, field: &'static str, limit: usize) -> Result<(), Error> {
    if exceeded {
        return Err(Error::Limit { field, limit });
    }
    Ok(())
}

pub(crate) const MAX_SERVICE_PORTS: usize = 256;

pub(crate) fn normalize_ports(
    ports: impl IntoIterator<Item = u16>,
    field: &'static str,
) -> Result<Vec<u16>, Error> {
    let mut ports: Vec<u16> = ports.into_iter().collect();
    ports.sort_unstable();
    ports.dedup();
    let (value, reason) = if ports.first().is_none_or(|port| *port == 0) {
        (0, Constraint::NonEmptyNonZeroPorts)
    } else if ports.len() > MAX_SERVICE_PORTS {
        (
            ports.len() as u64,
            Constraint::AtMost {
                maximum: MAX_SERVICE_PORTS as u64,
            },
        )
    } else {
        return Ok(ports);
    };
    Err(super::Error::InvalidLimit {
        field,
        value,
        reason,
    }
    .into())
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct StreamIssue<S> {
    pub number: u64,
    pub flow: ScopedFlowKey,
    pub stream: u64,
    pub status: S,
}

pub(crate) fn drain_batches<T, E>(
    items: impl IntoIterator<Item = T>,
    check: &mut impl FnMut() -> Result<(), Error>,
    emit: &mut impl FnMut(Vec<E>) -> Result<(), Error>,
    mut handle: impl FnMut(T, &mut Vec<E>) -> Result<(), Error>,
) -> Result<(), Error> {
    for item in items {
        check()?;
        let mut output = Vec::new();
        handle(item, &mut output)?;
        emit(output)?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct Delivery {
    pub flow: ScopedFlowKey,
    pub stream: u64,
    pub generation: u64,
    pub bytes: Bytes,
    pub sources: SourceSet,
}
#[derive(Clone, Debug)]
pub(crate) enum Event {
    Data(Delivery),
    Gap {
        flow: ScopedFlowKey,
        stream: u64,
        generation: u64,
    },
    Conflict {
        flow: ScopedFlowKey,
        stream: u64,
        generation: u64,
    },
    Closed {
        flow: ScopedFlowKey,
        stream: u64,
        generation: u64,
        reset: bool,
    },
    Evicted {
        flow: ScopedFlowKey,
        stream: u64,
        generation: u64,
    },
}
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_SNIFF_EVENTS: usize = 64;
const MAX_SNIFF_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecryptedTlsPolicy {
    Ignore,
    Http1,
    Http2,
}

#[derive(Clone, Debug)]
struct UndecidedSniff {
    order: u64,
    client_prefix: Vec<u8>,
    buffered: Vec<TcpEventRecord>,
    buffered_bytes: usize,
    client_closed: bool,
    has_data: bool,
    pending_scope: Option<Definition>,
}

#[derive(Clone, Debug)]
enum DecryptedDecision {
    Admitted,
    Rejected,
    Undecided(Box<UndecidedSniff>),
}

impl DecryptedDecision {
    fn buffered_bytes(&self) -> usize {
        match self {
            Self::Undecided(state) => state.buffered_bytes,
            Self::Admitted | Self::Rejected => 0,
        }
    }
}

#[derive(Clone, Debug)]
struct DecryptedStreamState {
    generation: u64,
    decision: DecryptedDecision,
    closed_flow: Option<ScopedFlowKey>,
}

pub(crate) struct TcpStreamFilter {
    ports: Vec<u16>,
    limits: Limits,
    decrypted_tls: DecryptedTlsPolicy,
    streams: HashSet<u64>,
    decrypted_streams: HashMap<u64, DecryptedStreamState>,
    undecided_bytes: usize,
    next_sniff_order: u64,
    scopes: BTreeMap<u32, Definition>,
    span_counts: HashMap<ScopedFlowKey, usize>,
    source_span_count: usize,
}

impl TcpStreamFilter {
    pub(crate) fn new(ports: Vec<u16>, limits: Limits) -> Self {
        Self::with_decrypted_tls(ports, limits, DecryptedTlsPolicy::Ignore)
    }

    pub(crate) fn with_decrypted_tls(
        ports: Vec<u16>,
        limits: Limits,
        decrypted_tls: DecryptedTlsPolicy,
    ) -> Self {
        Self {
            ports,
            limits,
            decrypted_tls,
            streams: HashSet::new(),
            decrypted_streams: HashMap::new(),
            undecided_bytes: 0,
            next_sniff_order: 0,
            scopes: BTreeMap::new(),
            span_counts: HashMap::new(),
            source_span_count: 0,
        }
    }

    pub(crate) fn scopes(&self) -> impl Iterator<Item = &Definition> {
        let mut extra = BTreeMap::new();
        if self.decrypted_tls == DecryptedTlsPolicy::Http1 {
            for state in self.decrypted_streams.values() {
                if let DecryptedDecision::Undecided(undecided) = &state.decision
                    && undecided.has_data
                    && let Some(scope) = &undecided.pending_scope
                    && !self.scopes.contains_key(&scope.id.get())
                {
                    extra.entry(scope.id.get()).or_insert(scope);
                }
            }
        }
        self.scopes.values().chain(extra.into_values())
    }

    #[cfg(test)]
    pub(crate) fn decrypted_stream_entries(&self) -> usize {
        self.decrypted_streams.len()
    }

    #[cfg(test)]
    pub(crate) fn undecided_buffered_bytes(&self) -> usize {
        self.undecided_bytes
    }

    pub(crate) fn observe(&mut self, record: &FrameRecord<'_>) -> Result<Vec<Event>, Error> {
        if let Some(view) = record.tcp
            && let Some(conversation) = view.conversation
            && self.matches(conversation.flow)
        {
            self.track_stream(conversation.index)?;
            if let Some(scope) = record.scope_definition(conversation.flow.scope) {
                self.scopes
                    .entry(scope.id.get())
                    .or_insert_with(|| scope.clone());
            }
        }
        let output = self.project_many(record.tcp_events, record.number)?;
        for event in record.tcp_events {
            if !event.decrypted_tls {
                continue;
            }
            let flow = event_flow(&event.event);
            let Some(scope) = record.scope_definition(flow.scope) else {
                continue;
            };
            if self.is_decrypted_admitted(event.stream, event.generation) {
                self.scopes
                    .entry(scope.id.get())
                    .or_insert_with(|| scope.clone());
            } else {
                self.record_undecided_scope(event.stream, event.generation, scope);
            }
        }
        if let Some(view) = record.tcp
            && let Some(conversation) = view.conversation
            && (self.matches(conversation.flow)
                || view.generation.is_some_and(|generation| {
                    self.is_decrypted_admitted(conversation.index, generation)
                }))
        {
            if let Some(scope) = record.scope_definition(conversation.flow.scope) {
                self.scopes
                    .entry(scope.id.get())
                    .or_insert_with(|| scope.clone());
            }
            self.track_source_spans(conversation.flow, view.pending_source_spans)?;
        }
        Ok(output)
    }

    pub(crate) fn trailing(
        &mut self,
        events: &[TcpEventRecord],
        number: u64,
    ) -> Result<Vec<Event>, Error> {
        let mut output = self.project_many(events, number)?;
        self.flush_undecided_eof(number, &mut output)?;
        Ok(output)
    }

    fn project_many(
        &mut self,
        events: &[TcpEventRecord],
        number: u64,
    ) -> Result<Vec<Event>, Error> {
        let mut output = Vec::new();
        for event in events {
            self.project(event, number, &mut output)?;
        }
        Ok(output)
    }

    fn project(
        &mut self,
        record: &TcpEventRecord,
        number: u64,
        output: &mut Vec<Event>,
    ) -> Result<(), Error> {
        let flow = event_flow(&record.event);
        let is_terminal = matches!(
            record.event,
            TcpEvent::Closed { .. } | TcpEvent::Evicted { .. }
        );
        if record.decrypted_tls {
            let events_to_emit = self.resolve_decrypted(record.stream, record.generation, record);
            if is_terminal {
                self.retire_decrypted_direction(record.stream, record.generation, flow);
            }
            for item in events_to_emit {
                self.emit_projected(&item, number, output)?;
            }
            return Ok(());
        }
        if !self.matches(flow) {
            return Ok(());
        }
        self.emit_projected(record, number, output)
    }

    fn emit_projected(
        &mut self,
        record: &TcpEventRecord,
        number: u64,
        output: &mut Vec<Event>,
    ) -> Result<(), Error> {
        let flow = event_flow(&record.event);
        if matches!(
            record.event,
            TcpEvent::Closed { .. } | TcpEvent::Evicted { .. }
        ) {
            self.forget_source_spans(flow);
        }
        self.track_stream(record.stream)?;
        match &record.event {
            TcpEvent::Data { bytes, sources, .. } => {
                for (bytes, set) in sources.slices(bytes) {
                    let Some(sources) = set else {
                        return Err(Error::Sources { number });
                    };
                    output.push(Event::Data(Delivery {
                        flow: flow.clone(),
                        stream: record.stream,
                        generation: record.generation,
                        bytes,
                        sources,
                    }));
                }
            }
            TcpEvent::Retransmission { conflicting, .. } if *conflicting => {
                output.push(Event::Conflict {
                    flow: flow.clone(),
                    stream: record.stream,
                    generation: record.generation,
                });
            }
            TcpEvent::Gap { .. } => output.push(Event::Gap {
                flow: flow.clone(),
                stream: record.stream,
                generation: record.generation,
            }),
            TcpEvent::Closed { reset, .. } => output.push(Event::Closed {
                flow: flow.clone(),
                stream: record.stream,
                generation: record.generation,
                reset: *reset,
            }),
            TcpEvent::Evicted { reason, .. } if *reason != EvictionReason::Reset => {
                output.push(Event::Evicted {
                    flow: flow.clone(),
                    stream: record.stream,
                    generation: record.generation,
                });
            }
            TcpEvent::Retransmission { .. } | TcpEvent::Evicted { .. } => {}
        }
        Ok(())
    }

    fn is_decrypted_admitted(&self, stream: u64, generation: u64) -> bool {
        self.decrypted_streams.get(&stream).is_some_and(|state| {
            state.generation == generation && matches!(state.decision, DecryptedDecision::Admitted)
        })
    }

    fn record_undecided_scope(&mut self, stream: u64, generation: u64, scope: &Definition) {
        if let Some(state) = self.decrypted_streams.get_mut(&stream)
            && state.generation == generation
            && let DecryptedDecision::Undecided(undecided) = &mut state.decision
            && undecided.pending_scope.is_none()
        {
            undecided.pending_scope = Some(scope.clone());
        }
    }

    fn promote_pending_scope(&mut self, scope: Option<Definition>) {
        if let Some(scope) = scope {
            self.scopes.entry(scope.id.get()).or_insert(scope);
        }
    }

    fn remove_decrypted_stream(&mut self, stream: u64) {
        if let Some(removed) = self.decrypted_streams.remove(&stream) {
            self.undecided_bytes = self
                .undecided_bytes
                .saturating_sub(removed.decision.buffered_bytes());
        }
    }

    fn retire_decrypted_direction(&mut self, stream: u64, generation: u64, flow: &ScopedFlowKey) {
        let remove = match self.decrypted_streams.get_mut(&stream) {
            Some(state) if state.generation == generation => match &state.closed_flow {
                None => {
                    state.closed_flow = Some(flow.clone());
                    false
                }
                Some(first) => first != flow,
            },
            _ => false,
        };
        if remove {
            self.remove_decrypted_stream(stream);
        }
    }

    fn flush_undecided_eof(&mut self, number: u64, output: &mut Vec<Event>) -> Result<(), Error> {
        let undecided_keys: Vec<u64> = self
            .decrypted_streams
            .iter()
            .filter_map(|(&stream, state)| {
                matches!(state.decision, DecryptedDecision::Undecided(_)).then_some(stream)
            })
            .collect();
        let mut pending = Vec::with_capacity(undecided_keys.len());
        for stream in undecided_keys {
            if let Some(state) = self.decrypted_streams.remove(&stream)
                && let DecryptedDecision::Undecided(undecided) = state.decision
            {
                self.undecided_bytes = self
                    .undecided_bytes
                    .saturating_sub(undecided.buffered_bytes);
                pending.push(undecided);
            }
        }
        if self.decrypted_tls != DecryptedTlsPolicy::Http1 {
            return Ok(());
        }
        pending.sort_unstable_by_key(|state| state.order);
        for undecided in pending {
            if !undecided.has_data {
                continue;
            }
            self.promote_pending_scope(undecided.pending_scope);
            for item in undecided.buffered {
                self.emit_projected(&item, number, output)?;
            }
        }
        Ok(())
    }

    fn resolve_decrypted(
        &mut self,
        stream: u64,
        generation: u64,
        record: &TcpEventRecord,
    ) -> Vec<TcpEventRecord> {
        if self.decrypted_tls == DecryptedTlsPolicy::Ignore {
            return Vec::new();
        }
        let alpn_decision = match (self.decrypted_tls, record.tls_alpn.as_deref()) {
            (DecryptedTlsPolicy::Http1, Some(b"http/1.1" | b"http/1.0"))
            | (DecryptedTlsPolicy::Http2, Some(b"h2")) => Some(true),
            (DecryptedTlsPolicy::Http1 | DecryptedTlsPolicy::Http2, Some(_)) => Some(false),
            (_, None) | (DecryptedTlsPolicy::Ignore, _) => None,
        };
        if let Some(false) = alpn_decision {
            if self
                .decrypted_streams
                .get(&stream)
                .is_some_and(|state| state.generation == generation)
            {
                self.remove_decrypted_stream(stream);
            }
            return Vec::new();
        }
        if let Some(true) = alpn_decision {
            let mut flushed = match self.take_undecided_state(stream, generation) {
                Some(undecided) => {
                    self.promote_pending_scope(undecided.pending_scope);
                    undecided.buffered
                }
                None => Vec::new(),
            };
            self.set_decrypted_decision(stream, generation, DecryptedDecision::Admitted);
            flushed.push(record.clone());
            return flushed;
        }
        if let Some(state) = self.decrypted_streams.get(&stream)
            && state.generation == generation
        {
            match state.decision {
                DecryptedDecision::Admitted => return vec![record.clone()],
                DecryptedDecision::Rejected => return Vec::new(),
                DecryptedDecision::Undecided(_) => {}
            }
        }
        let is_client = record.tls_client.unwrap_or(true);
        let other_closed = self
            .decrypted_streams
            .get(&stream)
            .is_some_and(|state| state.generation == generation && state.closed_flow.is_some());
        let existing = self.take_undecided_state(stream, generation);
        let existed = existing.is_some();
        let mut undecided = existing.unwrap_or_else(|| {
            let order = self.next_sniff_order;
            self.next_sniff_order = self.next_sniff_order.saturating_add(1);
            UndecidedSniff {
                order,
                client_prefix: Vec::new(),
                buffered: Vec::new(),
                buffered_bytes: 0,
                client_closed: false,
                has_data: false,
                pending_scope: None,
            }
        });

        match &record.event {
            TcpEvent::Data { bytes, .. } => {
                if bytes.is_empty() {
                    if existed {
                        self.set_decrypted_decision(
                            stream,
                            generation,
                            DecryptedDecision::Undecided(Box::new(undecided)),
                        );
                    }
                    return Vec::new();
                }
                if !is_client {
                    if undecided.client_closed {
                        return self.finalize_sniffed(stream, generation, false, undecided, record);
                    }
                    undecided.has_data = true;
                    return self.buffer_or_finalize_non_http2(
                        stream,
                        generation,
                        undecided,
                        record,
                        bytes.len(),
                    );
                }
                undecided.has_data = true;
                let needed = HTTP2_PREFACE
                    .len()
                    .saturating_sub(undecided.client_prefix.len());
                let take = needed.min(bytes.len());
                undecided.client_prefix.extend_from_slice(&bytes[..take]);
                if undecided.client_prefix == HTTP2_PREFACE {
                    return self.finalize_sniffed(stream, generation, true, undecided, record);
                }
                if !HTTP2_PREFACE.starts_with(&undecided.client_prefix) {
                    return self.finalize_sniffed(stream, generation, false, undecided, record);
                }
                self.buffer_or_finalize_non_http2(
                    stream,
                    generation,
                    undecided,
                    record,
                    bytes.len(),
                )
            }
            TcpEvent::Closed { .. } | TcpEvent::Evicted { .. } => {
                if is_client {
                    if undecided.has_data {
                        return self.finalize_sniffed(stream, generation, false, undecided, record);
                    }
                    if other_closed {
                        self.remove_decrypted_stream(stream);
                        return Vec::new();
                    }
                    undecided.client_closed = true;
                    self.store_undecided_if_room(stream, generation, undecided);
                    return Vec::new();
                }
                if undecided.client_closed {
                    if undecided.has_data {
                        return self.finalize_sniffed(stream, generation, false, undecided, record);
                    }
                    self.remove_decrypted_stream(stream);
                    return Vec::new();
                }
                if undecided.has_data {
                    return self
                        .buffer_or_finalize_non_http2(stream, generation, undecided, record, 0);
                }
                if existed {
                    self.set_decrypted_decision(
                        stream,
                        generation,
                        DecryptedDecision::Undecided(Box::new(undecided)),
                    );
                }
                Vec::new()
            }
            TcpEvent::Gap { .. } => {
                if is_client {
                    if undecided.has_data {
                        return self.finalize_sniffed(stream, generation, false, undecided, record);
                    }
                    undecided.client_closed = true;
                    if self.can_buffer_sniff(stream, &undecided, 0) {
                        undecided.buffered.push(record.clone());
                    }
                    self.store_undecided_if_room(stream, generation, undecided);
                    return Vec::new();
                }
                if undecided.has_data {
                    if undecided.client_closed {
                        return self.finalize_sniffed(stream, generation, false, undecided, record);
                    }
                    return self
                        .buffer_or_finalize_non_http2(stream, generation, undecided, record, 0);
                }
                if self.can_buffer_sniff(stream, &undecided, 0) {
                    undecided.buffered.push(record.clone());
                    self.store_undecided_if_room(stream, generation, undecided);
                } else if existed {
                    self.set_decrypted_decision(
                        stream,
                        generation,
                        DecryptedDecision::Undecided(Box::new(undecided)),
                    );
                }
                Vec::new()
            }
            TcpEvent::Retransmission { .. } => {
                if undecided.has_data {
                    return self
                        .buffer_or_finalize_non_http2(stream, generation, undecided, record, 0);
                }
                if self.can_buffer_sniff(stream, &undecided, 0) {
                    undecided.buffered.push(record.clone());
                    self.store_undecided_if_room(stream, generation, undecided);
                } else if existed {
                    self.set_decrypted_decision(
                        stream,
                        generation,
                        DecryptedDecision::Undecided(Box::new(undecided)),
                    );
                }
                Vec::new()
            }
        }
    }

    fn can_buffer_sniff(
        &self,
        stream: u64,
        undecided: &UndecidedSniff,
        extra_bytes: usize,
    ) -> bool {
        let existing_slot = self.decrypted_streams.contains_key(&stream);
        if !existing_slot && self.decrypted_streams.len() >= self.limits.max_streams {
            return false;
        }
        let replaced_bytes = self
            .decrypted_streams
            .get(&stream)
            .map_or(0, |state| state.decision.buffered_bytes());
        let next_events = undecided.buffered.len().saturating_add(1);
        let next_stream_bytes = undecided.buffered_bytes.saturating_add(extra_bytes);
        let next_total_bytes = self
            .undecided_bytes
            .saturating_sub(replaced_bytes)
            .saturating_add(next_stream_bytes);
        next_events <= MAX_SNIFF_EVENTS
            && next_stream_bytes <= MAX_SNIFF_BYTES
            && next_total_bytes <= self.limits.max_buffer_bytes
    }

    fn buffer_or_finalize_non_http2(
        &mut self,
        stream: u64,
        generation: u64,
        mut undecided: UndecidedSniff,
        record: &TcpEventRecord,
        extra_bytes: usize,
    ) -> Vec<TcpEventRecord> {
        if !self.can_buffer_sniff(stream, &undecided, extra_bytes) {
            return self.finalize_sniffed(stream, generation, false, undecided, record);
        }
        undecided.buffered.push(record.clone());
        undecided.buffered_bytes = undecided.buffered_bytes.saturating_add(extra_bytes);
        self.set_decrypted_decision(
            stream,
            generation,
            DecryptedDecision::Undecided(Box::new(undecided)),
        );
        Vec::new()
    }

    fn store_undecided_if_room(&mut self, stream: u64, generation: u64, undecided: UndecidedSniff) {
        if self.decrypted_streams.contains_key(&stream)
            || self.decrypted_streams.len() < self.limits.max_streams
        {
            self.set_decrypted_decision(
                stream,
                generation,
                DecryptedDecision::Undecided(Box::new(undecided)),
            );
        }
    }

    fn finalize_sniffed(
        &mut self,
        stream: u64,
        generation: u64,
        is_http2: bool,
        mut undecided: UndecidedSniff,
        record: &TcpEventRecord,
    ) -> Vec<TcpEventRecord> {
        let admitted = match self.decrypted_tls {
            DecryptedTlsPolicy::Http1 => !is_http2,
            DecryptedTlsPolicy::Http2 => is_http2,
            DecryptedTlsPolicy::Ignore => false,
        };
        if admitted {
            self.promote_pending_scope(undecided.pending_scope.take());
            self.set_decrypted_decision(stream, generation, DecryptedDecision::Admitted);
            undecided.buffered.push(record.clone());
            undecided.buffered
        } else {
            self.set_decrypted_decision(stream, generation, DecryptedDecision::Rejected);
            Vec::new()
        }
    }

    fn take_undecided_state(&mut self, stream: u64, generation: u64) -> Option<UndecidedSniff> {
        let state = self.decrypted_streams.get_mut(&stream)?;
        if state.generation != generation
            || !matches!(state.decision, DecryptedDecision::Undecided(_))
        {
            return None;
        }
        let previous = std::mem::replace(&mut state.decision, DecryptedDecision::Rejected);
        let DecryptedDecision::Undecided(undecided) = previous else {
            unreachable!("checked Undecided variant above");
        };
        self.undecided_bytes = self
            .undecided_bytes
            .saturating_sub(undecided.buffered_bytes);
        Some(*undecided)
    }

    fn set_decrypted_decision(
        &mut self,
        stream: u64,
        generation: u64,
        decision: DecryptedDecision,
    ) {
        let new_bytes = decision.buffered_bytes();
        if let Some(state) = self.decrypted_streams.get_mut(&stream)
            && state.generation == generation
        {
            let old = std::mem::replace(&mut state.decision, decision);
            self.undecided_bytes = self
                .undecided_bytes
                .saturating_sub(old.buffered_bytes())
                .saturating_add(new_bytes);
            return;
        }
        let is_admitted = matches!(decision, DecryptedDecision::Admitted);
        let has_slot = self.decrypted_streams.contains_key(&stream)
            || self.decrypted_streams.len() < self.limits.max_streams;
        if is_admitted || has_slot {
            if let Some(previous) = self.decrypted_streams.insert(
                stream,
                DecryptedStreamState {
                    generation,
                    decision,
                    closed_flow: None,
                },
            ) {
                self.undecided_bytes = self
                    .undecided_bytes
                    .saturating_sub(previous.decision.buffered_bytes());
            }
            self.undecided_bytes = self.undecided_bytes.saturating_add(new_bytes);
        }
    }

    fn matches(&self, flow: &ScopedFlowKey) -> bool {
        self.ports.contains(&flow.flow.source_port)
            || self.ports.contains(&flow.flow.destination_port)
    }

    fn track_source_spans(&mut self, flow: &ScopedFlowKey, spans: usize) -> Result<(), Error> {
        let previous = self.span_counts.remove(flow).unwrap_or(0);
        self.source_span_count = self.source_span_count.saturating_sub(previous);
        if spans != 0 {
            self.span_counts.insert(flow.clone(), spans);
            self.source_span_count = self.source_span_count.saturating_add(spans);
        }
        self.limits.check_source_spans(self.source_span_count)
    }

    fn forget_source_spans(&mut self, flow: &ScopedFlowKey) {
        if let Some(spans) = self.span_counts.remove(flow) {
            self.source_span_count = self.source_span_count.saturating_sub(spans);
        }
    }

    fn track_stream(&mut self, stream: u64) -> Result<(), Error> {
        if !self.streams.contains(&stream) {
            self.limits.check_streams(self.streams.len())?;
            self.streams.insert(stream);
        }
        Ok(())
    }
}

fn event_flow(event: &TcpEvent) -> &ScopedFlowKey {
    match event {
        TcpEvent::Data { flow, .. }
        | TcpEvent::Retransmission { flow, .. }
        | TcpEvent::Gap { flow, .. }
        | TcpEvent::Closed { flow, .. }
        | TcpEvent::Evicted { flow, .. } => flow,
    }
}
