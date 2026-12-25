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
pub(super) struct DecryptingState {
    first_flow: ScopedFlowKey,
    first: DecryptingDirection,
    reverse: DecryptingDirection,
    pending: Vec<PendingDecryptEvent>,
    alpn: Option<Bytes>,
}

impl DecryptingState {
    pub(super) fn new(
        first_flow: ScopedFlowKey,
        first_detect: &mut DetectingDirection,
        reverse_detect: &mut DetectingDirection,
        first_cipher: DirectionCipher,
        reverse_cipher: DirectionCipher,
        pending: Vec<PendingDecryptEvent>,
        alpn: Option<Bytes>,
    ) -> Self {
        Self {
            first_flow,
            first: DecryptingDirection::from_detecting(first_detect, first_cipher),
            reverse: DecryptingDirection::from_detecting(reverse_detect, reverse_cipher),
            pending,
            alpn,
        }
    }

    fn dir(&mut self, flow: &ScopedFlowKey) -> &mut DecryptingDirection {
        if *flow == self.first_flow {
            &mut self.first
        } else {
            &mut self.reverse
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

    pub(super) fn retained_bytes(&self) -> usize {
        self.first
            .retained_bytes()
            .saturating_add(self.reverse.retained_bytes())
    }

    pub(super) fn refresh_keys(
        &mut self,
        keylog: &KeyLog,
        output: &mut Vec<TcpEventRecord>,
    ) -> bool {
        self.first.refresh_keys(keylog, &mut self.alpn, output);
        self.reverse.refresh_keys(keylog, &mut self.alpn, output);
        self.is_complete()
    }

    pub(super) fn flush_pending(&mut self, output: &mut Vec<TcpEventRecord>) {
        self.first.drop_pending_and_fail(&self.alpn, output);
        self.reverse.drop_pending_and_fail(&self.alpn, output);
    }

    pub(super) fn drop_buffers_on_budget(&mut self, output: &mut Vec<TcpEventRecord>) {
        self.first.drop_all_buffers(&self.alpn, output);
        self.reverse.drop_all_buffers(&self.alpn, output);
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
                    let mut alpn = self.alpn.clone();
                    self.dir_by_side(side)
                        .apply_record(record, sources, meta, &mut alpn, output);
                    self.alpn = alpn;
                }
                PendingDecryptEvent::Event(mut record) => {
                    let flow = event_flow(&record.event).clone();
                    let alpn = self.alpn.clone();
                    let dir = self.dir(&flow);
                    if is_terminal(&record.event) {
                        dir.closed = true;
                    }
                    if !dir.pending.is_empty() {
                        dir.queue_event(record, &alpn, output);
                    } else {
                        record.decrypted_tls = true;
                        record.tls_alpn = alpn;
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
                let mut alpn = self.alpn.clone();
                let result = self
                    .dir(flow)
                    .push_bytes(bytes, sources, &meta, &mut alpn, output);
                self.alpn = alpn;
                result?;
                Ok(false)
            }
            TcpEvent::Closed { .. } | TcpEvent::Evicted { .. } => {
                let alpn = self.alpn.clone();
                let dir = self.dir(flow);
                dir.closed = true;
                if !dir.pending.is_empty() {
                    dir.queue_event(record, &alpn, output);
                } else {
                    record.decrypted_tls = true;
                    record.tls_alpn = alpn;
                    output.push(record);
                }
                Ok(self.is_complete())
            }
            TcpEvent::Gap { .. } => {
                let alpn = self.alpn.clone();
                let dir = self.dir(flow);
                dir.drop_all_buffers(&alpn, output);
                record.decrypted_tls = true;
                record.tls_alpn = alpn;
                output.push(record);
                Ok(false)
            }
            TcpEvent::Retransmission { .. } => {
                let alpn = self.alpn.clone();
                let dir = self.dir(flow);
                if !dir.pending.is_empty() {
                    dir.queue_event(record, &alpn, output);
                } else {
                    record.decrypted_tls = true;
                    record.tls_alpn = alpn;
                    output.push(record);
                }
                Ok(false)
            }
        }
    }
}

#[derive(Debug)]
struct DecryptingDirection {
    cipher: DirectionCipher,
    record_buf: BytesMut,
    sources: SourceSpanQueue,
    pending: VecDeque<PendingDirectionEvent>,
    pending_bytes: usize,
    failed: bool,
    closed: bool,
}

impl DecryptingDirection {
    fn from_detecting(detect: &mut DetectingDirection, cipher: DirectionCipher) -> Self {
        Self {
            cipher,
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

    fn push_bytes(
        &mut self,
        bytes: &[u8],
        delivery_sources: &DataSources,
        meta: &TcpEventMeta,
        alpn: &mut Option<Bytes>,
        output: &mut Vec<TcpEventRecord>,
    ) -> Result<(), provenance::Error> {
        if self.failed {
            return Ok(());
        }
        if self.record_buf.len().saturating_add(bytes.len()) > MAX_DIRECTION_BUFFER {
            self.drop_all_buffers(alpn, output);
            return Ok(());
        }
        self.record_buf.extend_from_slice(bytes);
        self.sources.push(bytes.len(), delivery_sources);
        loop {
            if self.record_buf.is_empty() {
                break;
            }
            match parse_record(&self.record_buf) {
                Outcome::Complete { consumed, value } => {
                    self.record_buf.advance(consumed);
                    let record_sources = self.sources.take(consumed)?;
                    self.apply_record(value, record_sources, meta.clone(), alpn, output);
                    if self.failed {
                        self.record_buf.clear();
                        self.sources.clear();
                        break;
                    }
                }
                Outcome::NeedMore { .. } => break,
                Outcome::Malformed(_) => {
                    self.drop_all_buffers(alpn, output);
                    break;
                }
            }
        }
        Ok(())
    }

    fn apply_record(
        &mut self,
        record: Record,
        sources: Option<SourceSet>,
        meta: TcpEventMeta,
        alpn: &mut Option<Bytes>,
        output: &mut Vec<TcpEventRecord>,
    ) {
        if self.failed {
            return;
        }
        if !self.pending.is_empty() {
            self.queue_record(record, sources, meta, alpn, output);
            return;
        }
        match self.cipher.decrypt(&record) {
            CipherOutput::ApplicationData(plaintext) => {
                if alpn.is_none() {
                    *alpn = self.cipher.alpn();
                }
                emit_plaintext(plaintext, sources, &meta, alpn, output);
            }
            CipherOutput::Control => {
                if alpn.is_none() {
                    *alpn = self.cipher.alpn();
                }
            }
            CipherOutput::NeedKey => {
                self.queue_record(record, sources, meta, alpn, output);
            }
            CipherOutput::Failed => {
                self.failed = true;
            }
        }
    }

    fn queue_record(
        &mut self,
        record: Record,
        sources: Option<SourceSet>,
        meta: TcpEventMeta,
        alpn: &Option<Bytes>,
        output: &mut Vec<TcpEventRecord>,
    ) {
        let item = PendingDirectionEvent::Record {
            record,
            sources,
            meta,
        };
        let charge = item.charge();
        if self.pending_bytes.saturating_add(charge) > MAX_DIRECTION_BUFFER {
            self.drop_pending_and_fail(alpn, output);
            return;
        }
        self.pending_bytes = self.pending_bytes.saturating_add(charge);
        self.pending.push_back(item);
    }

    fn queue_event(
        &mut self,
        mut record: TcpEventRecord,
        alpn: &Option<Bytes>,
        output: &mut Vec<TcpEventRecord>,
    ) {
        let item = PendingDirectionEvent::Event(record);
        let charge = item.charge();
        if self.pending_bytes.saturating_add(charge) > MAX_DIRECTION_BUFFER {
            self.drop_pending_and_fail(alpn, output);
            if let PendingDirectionEvent::Event(mut ev) = item {
                ev.decrypted_tls = true;
                ev.tls_alpn = alpn.clone();
                output.push(ev);
            }
            return;
        }
        if let PendingDirectionEvent::Event(ev) = item {
            record = ev;
            self.pending_bytes = self.pending_bytes.saturating_add(charge);
            self.pending.push_back(PendingDirectionEvent::Event(record));
        }
    }

    fn refresh_keys(
        &mut self,
        keylog: &KeyLog,
        alpn: &mut Option<Bytes>,
        output: &mut Vec<TcpEventRecord>,
    ) {
        if self.failed || !self.cipher.refresh_keys(keylog) || self.pending.is_empty() {
            return;
        }
        let mut remaining = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        while let Some(item) = remaining.pop_front() {
            if self.failed {
                if let PendingDirectionEvent::Event(mut ev) = item {
                    ev.decrypted_tls = true;
                    ev.tls_alpn = alpn.clone();
                    output.push(ev);
                }
                continue;
            }
            match item {
                PendingDirectionEvent::Record {
                    record,
                    sources,
                    meta,
                } => match self.cipher.decrypt(&record) {
                    CipherOutput::ApplicationData(plaintext) => {
                        if alpn.is_none() {
                            *alpn = self.cipher.alpn();
                        }
                        emit_plaintext(plaintext, sources, &meta, alpn, output);
                    }
                    CipherOutput::Control => {
                        if alpn.is_none() {
                            *alpn = self.cipher.alpn();
                        }
                    }
                    CipherOutput::NeedKey => {
                        remaining.push_front(PendingDirectionEvent::Record {
                            record,
                            sources,
                            meta,
                        });
                        self.pending_bytes =
                            remaining.iter().map(PendingDirectionEvent::charge).sum();
                        self.pending = remaining;
                        break;
                    }
                    CipherOutput::Failed => {
                        self.failed = true;
                    }
                },
                PendingDirectionEvent::Event(mut ev) => {
                    ev.decrypted_tls = true;
                    ev.tls_alpn = alpn.clone();
                    output.push(ev);
                }
            }
        }
    }

    fn drop_pending_and_fail(&mut self, alpn: &Option<Bytes>, output: &mut Vec<TcpEventRecord>) {
        if self.pending.is_empty() {
            return;
        }
        for item in self.pending.drain(..) {
            if let PendingDirectionEvent::Event(mut ev) = item {
                ev.decrypted_tls = true;
                ev.tls_alpn = alpn.clone();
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

fn emit_plaintext(
    plaintext: Vec<u8>,
    sources: Option<SourceSet>,
    meta: &TcpEventMeta,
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
