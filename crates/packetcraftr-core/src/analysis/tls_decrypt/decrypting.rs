// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Active TLS decryption state, per-direction pending queues, and source-span tracking.

use std::collections::VecDeque;

use bytes::{Buf as _, Bytes, BytesMut};

use crate::analysis::ScopedFlowKey;
use crate::analysis::keylog::KeyLog;
use crate::analysis::pipeline::TcpEventRecord;
use crate::analysis::provenance::{self, SourceSet};
use crate::analysis::reassembly::tcp::{DataSources, Event as TcpEvent};
use crate::protocol::application::tls::{Outcome, Record, parse_record};

use super::direction::{CipherOutput, DirectionCipher};
use super::stream::{
    DetectingDirection, MAX_DIRECTION_BUFFER, PendingDecryptEvent, Side, TcpEventMeta,
};

#[derive(Debug, Default)]
pub(super) struct SourceSpanQueue {
    spans: VecDeque<(usize, Option<SourceSet>)>,
}

impl SourceSpanQueue {
    pub(super) fn push(&mut self, len: usize, sources: &DataSources) {
        if len == 0 {
            return;
        }
        match sources {
            DataSources::Empty => self.push_span(len, None),
            DataSources::Single(set) => self.push_span(len, Some(set.clone())),
            DataSources::Spans(spans) => {
                let mut remaining = len;
                for (span_len, set) in spans {
                    if remaining == 0 {
                        break;
                    }
                    let take = (*span_len).min(remaining);
                    self.push_span(take, Some(set.clone()));
                    remaining -= take;
                }
                if remaining > 0 {
                    self.push_span(remaining, None);
                }
            }
        }
    }

    fn push_span(&mut self, len: usize, set: Option<SourceSet>) {
        if len == 0 {
            return;
        }
        if let Some((last_len, last_set)) = self.spans.back_mut()
            && *last_set == set
        {
            *last_len = last_len.saturating_add(len);
            return;
        }
        self.spans.push_back((len, set));
    }

    pub(super) fn take(
        &mut self,
        mut consumed: usize,
    ) -> Result<Option<SourceSet>, provenance::Error> {
        let mut merged: Option<SourceSet> = None;
        while consumed > 0 {
            let Some((front_len, front_sources)) = self.spans.front_mut() else {
                break;
            };
            let take = consumed.min(*front_len);
            merged = merge_option_sources(merged, front_sources.clone())?;
            *front_len -= take;
            consumed -= take;
            if *front_len == 0 {
                self.spans.pop_front();
            }
        }
        Ok(merged)
    }

    pub(super) fn clear(&mut self) {
        self.spans.clear();
    }
}

#[derive(Debug)]
enum PendingDirectionEvent {
    Record {
        record: Record,
        sources: Option<SourceSet>,
        meta: TcpEventMeta,
    },
    Event(TcpEventRecord),
}

impl PendingDirectionEvent {
    fn charge(&self) -> usize {
        let payload = match self {
            Self::Record { record, .. } => record.body.len(),
            Self::Event(record) => event_payload_len(&record.event),
        };
        payload.saturating_add(size_of::<Self>())
    }
}

#[derive(Debug)]
struct QueuedDirectionEvent {
    order: u64,
    item: PendingDirectionEvent,
}

#[derive(Debug)]
pub(super) struct DecryptingState {
    first_flow: ScopedFlowKey,
    client_side: Side,
    first: DecryptingDirection,
    reverse: DecryptingDirection,
    pending: Vec<PendingDecryptEvent>,
    alpn: Option<Bytes>,
    next_order: u64,
    reset: bool,
}

impl DecryptingState {
    #[allow(
        clippy::too_many_arguments,
        reason = "transitions all handshake state into active decryption without an intermediate wrapper"
    )]
    pub(super) fn new(
        first_flow: ScopedFlowKey,
        client_side: Side,
        first_detect: &mut DetectingDirection,
        reverse_detect: &mut DetectingDirection,
        first_cipher: DirectionCipher,
        reverse_cipher: DirectionCipher,
        pending: Vec<PendingDecryptEvent>,
        alpn: Option<Bytes>,
    ) -> Self {
        Self {
            first_flow,
            client_side,
            first: DecryptingDirection::from_detecting(
                first_detect,
                first_cipher,
                client_side == Side::First,
            ),
            reverse: DecryptingDirection::from_detecting(
                reverse_detect,
                reverse_cipher,
                client_side == Side::Reverse,
            ),
            pending,
            alpn,
            next_order: 0,
            reset: false,
        }
    }

    const fn is_client(&self, side: Side) -> bool {
        matches!(
            (self.client_side, side),
            (Side::First, Side::First) | (Side::Reverse, Side::Reverse)
        )
    }

    fn alloc_order(&mut self) -> u64 {
        let order = self.next_order;
        self.next_order = self.next_order.saturating_add(1);
        order
    }

    fn side_of(&self, flow: &ScopedFlowKey) -> Side {
        if *flow == self.first_flow {
            Side::First
        } else {
            Side::Reverse
        }
    }

    fn dir_by_side(&mut self, side: Side) -> &mut DecryptingDirection {
        match side {
            Side::First => &mut self.first,
            Side::Reverse => &mut self.reverse,
        }
    }

    pub(super) fn is_complete(&self) -> bool {
        self.first.closed
            && self.reverse.closed
            && self.first.pending.is_empty()
            && self.reverse.pending.is_empty()
    }

    pub(super) fn is_completed_for_eviction(&self) -> bool {
        (self.first.closed && self.reverse.closed) || self.reset
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.first
            .retained_bytes()
            .saturating_add(self.reverse.retained_bytes())
    }

    fn has_any_pending(&self) -> bool {
        !self.first.pending.is_empty() || !self.reverse.pending.is_empty()
    }

    fn oldest_pending_side(&self) -> Option<Side> {
        match (self.first.front_order(), self.reverse.front_order()) {
            (Some(a), Some(b)) => Some(if a <= b { Side::First } else { Side::Reverse }),
            (Some(_), None) => Some(Side::First),
            (None, Some(_)) => Some(Side::Reverse),
            (None, None) => None,
        }
    }

    pub(super) fn refresh_keys(
        &mut self,
        keylog: &KeyLog,
        output: &mut Vec<TcpEventRecord>,
    ) -> bool {
        let first_updated = !self.first.failed && self.first.cipher.refresh_keys(keylog);
        let reverse_updated = !self.reverse.failed && self.reverse.cipher.refresh_keys(keylog);
        if first_updated || reverse_updated {
            self.drain_pending(output);
        }
        self.is_complete()
    }

    pub(super) fn flush_pending(&mut self, output: &mut Vec<TcpEventRecord>) {
        self.fallback_skip_unkeyed_handshake(output);
        while self.has_any_pending() {
            self.drain_pending(output);
            let Some(blocker) = self.oldest_pending_side() else {
                break;
            };
            self.dir_by_side(blocker).failed = true;
        }
    }

    pub(super) fn drop_buffers_on_budget(&mut self, output: &mut Vec<TcpEventRecord>) {
        self.flush_pending(output);
        if self.first.retained_bytes() > 0 {
            self.first.drop_all_buffers(&self.alpn, output);
        }
        if self.reverse.retained_bytes() > 0 {
            self.reverse.drop_all_buffers(&self.alpn, output);
        }
    }

    fn fallback_skip_unkeyed_handshake(&mut self, output: &mut Vec<TcpEventRecord>) -> bool {
        let first_ready = !self.first.failed && self.first.cipher.enable_unkeyed_handshake_skip();
        let reverse_ready =
            !self.reverse.failed && self.reverse.cipher.enable_unkeyed_handshake_skip();
        if !first_ready && !reverse_ready {
            return false;
        }
        self.drain_pending(output);
        true
    }

    fn drain_pending(&mut self, output: &mut Vec<TcpEventRecord>) {
        while let Some(side) = self.oldest_pending_side() {
            let blocked = match side {
                Side::First => self.first.step_pending(&mut self.alpn, output),
                Side::Reverse => self.reverse.step_pending(&mut self.alpn, output),
            };
            if blocked {
                break;
            }
        }
    }

    pub(super) fn drain_all(&mut self, output: &mut Vec<TcpEventRecord>) -> bool {
        let pending = std::mem::take(&mut self.pending);
        for item in pending {
            match item {
                PendingDecryptEvent::Record {
                    side,
                    record,
                    sources,
                    meta,
                } => {
                    self.apply_record_on(side, record, sources, meta, output);
                }
                PendingDecryptEvent::Event(mut record) => {
                    let side = self.side_of(event_flow(&record.event));
                    if matches!(record.event, TcpEvent::Closed { reset: true, .. }) {
                        self.reset = true;
                    }
                    if is_terminal(&record.event) {
                        self.dir_by_side(side).closed = true;
                    }
                    if self.has_any_pending() {
                        self.queue_event_on(side, record, output);
                    } else {
                        stamp_decrypted_event(&mut record, self.is_client(side), &self.alpn);
                        output.push(record);
                    }
                }
            }
        }
        self.is_complete()
    }

    pub(super) fn handle(
        &mut self,
        mut record: TcpEventRecord,
        frame_number: u64,
        flow: &ScopedFlowKey,
        output: &mut Vec<TcpEventRecord>,
    ) -> Result<bool, provenance::Error> {
        let delivery_frame = record.delivery_frame.unwrap_or(frame_number);
        let side = self.side_of(flow);
        match &record.event {
            TcpEvent::Data {
                bytes,
                sources,
                sequence,
                ..
            } => {
                let meta = TcpEventMeta {
                    stream: record.stream,
                    generation: record.generation,
                    direction_generation: record.direction_generation,
                    delivery_frame,
                    flow: flow.clone(),
                    sequence: *sequence,
                };
                self.push_bytes_on(side, bytes, sources, &meta, output)?;
                Ok(false)
            }
            TcpEvent::Closed { reset, .. } => {
                self.reset |= *reset;
                self.dir_by_side(side).closed = true;
                if self.has_any_pending() {
                    self.queue_event_on(side, record, output);
                } else {
                    stamp_decrypted_event(&mut record, self.is_client(side), &self.alpn);
                    output.push(record);
                }
                Ok(self.is_complete())
            }
            TcpEvent::Evicted { .. } => {
                self.dir_by_side(side).closed = true;
                if self.has_any_pending() {
                    self.queue_event_on(side, record, output);
                } else {
                    stamp_decrypted_event(&mut record, self.is_client(side), &self.alpn);
                    output.push(record);
                }
                Ok(self.is_complete())
            }
            TcpEvent::Gap { .. } => {
                if self.has_any_pending() {
                    self.flush_pending(output);
                }
                let alpn = self.alpn.clone();
                self.dir_by_side(side).drop_all_buffers(&alpn, output);
                stamp_decrypted_event(&mut record, self.is_client(side), &alpn);
                output.push(record);
                Ok(false)
            }
            TcpEvent::Retransmission { .. } => {
                if self.has_any_pending() {
                    self.queue_event_on(side, record, output);
                } else {
                    stamp_decrypted_event(&mut record, self.is_client(side), &self.alpn);
                    output.push(record);
                }
                Ok(false)
            }
        }
    }

    fn push_bytes_on(
        &mut self,
        side: Side,
        bytes: &[u8],
        delivery_sources: &DataSources,
        meta: &TcpEventMeta,
        output: &mut Vec<TcpEventRecord>,
    ) -> Result<(), provenance::Error> {
        {
            let alpn = self.alpn.clone();
            let dir = self.dir_by_side(side);
            if dir.failed {
                return Ok(());
            }
            if dir.record_buf.len().saturating_add(bytes.len()) > MAX_DIRECTION_BUFFER {
                dir.drop_all_buffers(&alpn, output);
                return Ok(());
            }
            dir.record_buf.extend_from_slice(bytes);
            dir.sources.push(bytes.len(), delivery_sources);
        }
        loop {
            let next = {
                let alpn = self.alpn.clone();
                let dir = self.dir_by_side(side);
                if dir.record_buf.is_empty() {
                    break;
                }
                match parse_record(&dir.record_buf) {
                    Outcome::Complete { consumed, value } => {
                        dir.record_buf.advance(consumed);
                        let record_sources = dir.sources.take(consumed)?;
                        Some((value, record_sources))
                    }
                    Outcome::NeedMore { .. } => None,
                    Outcome::Malformed(_) => {
                        dir.drop_all_buffers(&alpn, output);
                        None
                    }
                }
            };
            let Some((value, record_sources)) = next else {
                break;
            };
            self.apply_record_on(side, value, record_sources, meta.clone(), output);
            let dir = self.dir_by_side(side);
            if dir.failed {
                dir.record_buf.clear();
                dir.sources.clear();
                break;
            }
        }
        Ok(())
    }

    fn apply_record_on(
        &mut self,
        side: Side,
        record: Record,
        sources: Option<SourceSet>,
        meta: TcpEventMeta,
        output: &mut Vec<TcpEventRecord>,
    ) {
        if self.dir_by_side(side).failed {
            return;
        }
        if self.has_any_pending() {
            self.queue_record_on(side, record, sources, meta, output);
            return;
        }
        let is_client = self.is_client(side);
        let outcome = self.dir_by_side(side).cipher.decrypt(&record);
        match outcome {
            CipherOutput::ApplicationData(plaintext) => {
                if self.alpn.is_none() {
                    self.alpn = self.dir_by_side(side).cipher.alpn();
                }
                emit_plaintext(plaintext, sources, &meta, is_client, &self.alpn, output);
            }
            CipherOutput::Control => {
                if self.alpn.is_none() {
                    self.alpn = self.dir_by_side(side).cipher.alpn();
                }
            }
            CipherOutput::NeedKey => {
                self.queue_record_on(side, record, sources, meta, output);
            }
            CipherOutput::Failed => {
                self.dir_by_side(side).failed = true;
            }
        }
    }

    fn make_pending_room(&mut self, side: Side, charge: usize, output: &mut Vec<TcpEventRecord>) {
        while self.dir_by_side(side).pending_bytes.saturating_add(charge) > MAX_DIRECTION_BUFFER {
            if self.fallback_skip_unkeyed_handshake(output) {
                continue;
            }
            let Some(blocker) = self.oldest_pending_side() else {
                break;
            };
            self.dir_by_side(blocker).failed = true;
            self.drain_pending(output);
        }
    }

    fn queue_record_on(
        &mut self,
        side: Side,
        record: Record,
        sources: Option<SourceSet>,
        meta: TcpEventMeta,
        output: &mut Vec<TcpEventRecord>,
    ) {
        let item = PendingDirectionEvent::Record {
            record,
            sources,
            meta,
        };
        let charge = item.charge();
        self.make_pending_room(side, charge, output);
        if self.dir_by_side(side).failed || charge > MAX_DIRECTION_BUFFER {
            self.dir_by_side(side).failed = true;
            return;
        }
        if !self.has_any_pending() {
            let PendingDirectionEvent::Record {
                record,
                sources,
                meta,
            } = item
            else {
                unreachable!("record variant matched");
            };
            let is_client = self.is_client(side);
            let outcome = self.dir_by_side(side).cipher.decrypt(&record);
            match outcome {
                CipherOutput::ApplicationData(plaintext) => {
                    if self.alpn.is_none() {
                        self.alpn = self.dir_by_side(side).cipher.alpn();
                    }
                    emit_plaintext(plaintext, sources, &meta, is_client, &self.alpn, output);
                    return;
                }
                CipherOutput::Control => {
                    if self.alpn.is_none() {
                        self.alpn = self.dir_by_side(side).cipher.alpn();
                    }
                    return;
                }
                CipherOutput::Failed => {
                    self.dir_by_side(side).failed = true;
                    return;
                }
                CipherOutput::NeedKey => {
                    let order = self.alloc_order();
                    let dir = self.dir_by_side(side);
                    dir.pending_bytes = dir.pending_bytes.saturating_add(charge);
                    dir.pending.push_back(QueuedDirectionEvent {
                        order,
                        item: PendingDirectionEvent::Record {
                            record,
                            sources,
                            meta,
                        },
                    });
                    return;
                }
            }
        }
        let order = self.alloc_order();
        let dir = self.dir_by_side(side);
        dir.pending_bytes = dir.pending_bytes.saturating_add(charge);
        dir.pending.push_back(QueuedDirectionEvent { order, item });
    }

    fn queue_event_on(
        &mut self,
        side: Side,
        record: TcpEventRecord,
        output: &mut Vec<TcpEventRecord>,
    ) {
        let item = PendingDirectionEvent::Event(record);
        let charge = item.charge();
        self.make_pending_room(side, charge, output);
        if !self.has_any_pending()
            || self.dir_by_side(side).pending_bytes.saturating_add(charge) > MAX_DIRECTION_BUFFER
        {
            if let PendingDirectionEvent::Event(mut ev) = item {
                stamp_decrypted_event(&mut ev, self.is_client(side), &self.alpn);
                output.push(ev);
            }
            return;
        }
        let order = self.alloc_order();
        let dir = self.dir_by_side(side);
        dir.pending_bytes = dir.pending_bytes.saturating_add(charge);
        dir.pending.push_back(QueuedDirectionEvent { order, item });
    }
}

#[derive(Debug)]
struct DecryptingDirection {
    cipher: DirectionCipher,
    is_client: bool,
    record_buf: BytesMut,
    sources: SourceSpanQueue,
    pending: VecDeque<QueuedDirectionEvent>,
    pending_bytes: usize,
    failed: bool,
    closed: bool,
}

impl DecryptingDirection {
    fn from_detecting(
        detect: &mut DetectingDirection,
        cipher: DirectionCipher,
        is_client: bool,
    ) -> Self {
        Self {
            cipher,
            is_client,
            record_buf: std::mem::take(&mut detect.record_buf),
            sources: std::mem::take(&mut detect.sources),
            pending: VecDeque::new(),
            pending_bytes: 0,
            failed: false,
            closed: false,
        }
    }

    fn retained_bytes(&self) -> usize {
        self.record_buf
            .len()
            .saturating_add(self.pending_bytes)
            .saturating_add(self.cipher.buffered_bytes())
    }

    fn front_order(&self) -> Option<u64> {
        self.pending.front().map(|queued| queued.order)
    }

    fn step_pending(&mut self, alpn: &mut Option<Bytes>, output: &mut Vec<TcpEventRecord>) -> bool {
        let Some(queued) = self.pending.pop_front() else {
            return true;
        };
        let charge = queued.item.charge();
        if self.failed {
            self.pending_bytes = self.pending_bytes.saturating_sub(charge);
            if let PendingDirectionEvent::Event(mut ev) = queued.item {
                stamp_decrypted_event(&mut ev, self.is_client, alpn);
                output.push(ev);
            }
            return false;
        }
        match queued.item {
            PendingDirectionEvent::Record {
                record,
                sources,
                meta,
            } => match self.cipher.decrypt(&record) {
                CipherOutput::ApplicationData(plaintext) => {
                    self.pending_bytes = self.pending_bytes.saturating_sub(charge);
                    if alpn.is_none() {
                        *alpn = self.cipher.alpn();
                    }
                    emit_plaintext(plaintext, sources, &meta, self.is_client, alpn, output);
                    false
                }
                CipherOutput::Control => {
                    self.pending_bytes = self.pending_bytes.saturating_sub(charge);
                    if alpn.is_none() {
                        *alpn = self.cipher.alpn();
                    }
                    false
                }
                CipherOutput::NeedKey => {
                    self.pending.push_front(QueuedDirectionEvent {
                        order: queued.order,
                        item: PendingDirectionEvent::Record {
                            record,
                            sources,
                            meta,
                        },
                    });
                    true
                }
                CipherOutput::Failed => {
                    self.pending_bytes = self.pending_bytes.saturating_sub(charge);
                    self.failed = true;
                    false
                }
            },
            PendingDirectionEvent::Event(mut ev) => {
                self.pending_bytes = self.pending_bytes.saturating_sub(charge);
                stamp_decrypted_event(&mut ev, self.is_client, alpn);
                output.push(ev);
                false
            }
        }
    }

    fn drop_pending_and_fail(&mut self, alpn: &Option<Bytes>, output: &mut Vec<TcpEventRecord>) {
        if self.pending.is_empty() {
            return;
        }
        for queued in self.pending.drain(..) {
            if let PendingDirectionEvent::Event(mut ev) = queued.item {
                stamp_decrypted_event(&mut ev, self.is_client, alpn);
                output.push(ev);
            }
        }
        self.pending_bytes = 0;
        self.failed = true;
    }

    fn drop_all_buffers(&mut self, alpn: &Option<Bytes>, output: &mut Vec<TcpEventRecord>) {
        self.drop_pending_and_fail(alpn, output);
        self.record_buf.clear();
        self.sources.clear();
        self.failed = true;
    }
}

fn stamp_decrypted_event(record: &mut TcpEventRecord, is_client: bool, alpn: &Option<Bytes>) {
    record.decrypted_tls = true;
    record.tls_client = Some(is_client);
    record.tls_alpn = alpn.clone();
}

fn emit_plaintext(
    plaintext: Vec<u8>,
    sources: Option<SourceSet>,
    meta: &TcpEventMeta,
    is_client: bool,
    alpn: &Option<Bytes>,
    output: &mut Vec<TcpEventRecord>,
) {
    if plaintext.is_empty() {
        return;
    }
    let data_sources = match sources {
        Some(set) => DataSources::Single(set),
        None => DataSources::Empty,
    };
    output.push(TcpEventRecord {
        stream: meta.stream,
        generation: meta.generation,
        direction_generation: meta.direction_generation,
        decrypted_tls: true,
        tls_client: Some(is_client),
        tls_alpn: alpn.clone(),
        delivery_frame: Some(meta.delivery_frame),
        event: TcpEvent::Data {
            flow: meta.flow.clone(),
            sequence: meta.sequence,
            bytes: Bytes::from(plaintext),
            sources: data_sources,
        },
    });
}

pub(super) fn event_flow(event: &TcpEvent) -> &ScopedFlowKey {
    match event {
        TcpEvent::Data { flow, .. }
        | TcpEvent::Retransmission { flow, .. }
        | TcpEvent::Gap { flow, .. }
        | TcpEvent::Closed { flow, .. }
        | TcpEvent::Evicted { flow, .. } => flow,
    }
}

pub(super) fn event_payload_len(event: &TcpEvent) -> usize {
    match event {
        TcpEvent::Data { bytes, .. } => bytes.len(),
        _ => 0,
    }
}

pub(super) fn event_charge(record: &TcpEventRecord) -> usize {
    event_payload_len(&record.event).saturating_add(size_of::<TcpEventRecord>())
}

pub(super) fn is_terminal(event: &TcpEvent) -> bool {
    matches!(event, TcpEvent::Closed { .. } | TcpEvent::Evicted { .. })
}

fn merge_option_sources(
    existing: Option<SourceSet>,
    next: Option<SourceSet>,
) -> Result<Option<SourceSet>, provenance::Error> {
    match (existing, next) {
        (None, other) | (other, None) => Ok(other),
        (Some(a), Some(b)) => a.union(&b).map(Some),
    }
}
