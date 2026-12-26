// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Stateful TCP stream TLS 1.2/1.3 decryptor that sits between TCP reassembly
//! and downstream application collectors (`http`, `http2`, `follow`).

use std::collections::HashMap;

use bytes::{Buf as _, Bytes, BytesMut};

use crate::analysis::ScopedFlowKey;
use crate::analysis::conversation_index::CanonicalFlow;
use crate::analysis::keylog::{KeyLog, Label};
use crate::analysis::pipeline::TcpEventRecord;
use crate::analysis::provenance::{self, SourceSet};
use crate::analysis::reassembly::tcp::Event as TcpEvent;
use crate::protocol::application::tls::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE, Handshake, Outcome, Record, looks_like_record_start, parse_handshake,
    parse_record,
};

use super::crypto::{
    MAX_ECH_TRIAL_RECORDS_PER_SIDE, TLS_VERSION_12, TLS_VERSION_13, Tls12Cipher, Tls12Suite,
    Tls13Cipher, Tls13Suite, resolve_tls13_ech_random,
};
use super::decrypting::{
    DecryptingState, SourceSpanQueue, event_charge, event_flow, event_payload_len, is_terminal,
};
use super::direction::{DirectionCipher, Tls12Direction, Tls13Direction};

/// Maximum buffered bytes per direction before degrading a conversation to passthrough.
pub(super) const MAX_DIRECTION_BUFFER: usize = 256 * 1024;

/// Transforms reassembled TCP events by decrypting TLS 1.2/1.3 application data
/// when matching secrets exist in the active [`KeyLog`].
#[derive(Debug)]
pub(crate) struct TcpTlsDecryptor {
    max_flows: usize,
    max_buffered_bytes: usize,
    buffered_bytes: usize,
    keylog_revision: u64,
    next_order: u64,
    conversations: HashMap<(CanonicalFlow, u64), Conversation>,
}

impl TcpTlsDecryptor {
    pub(crate) fn with_budget(max_flows: usize, max_buffered_bytes: usize) -> Self {
        Self {
            max_flows,
            max_buffered_bytes,
            buffered_bytes: 0,
            keylog_revision: 0,
            next_order: 0,
            conversations: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub(crate) fn transform(
        &mut self,
        events: Vec<TcpEventRecord>,
        frame_number: u64,
        keylog: &KeyLog,
    ) -> Result<Vec<TcpEventRecord>, provenance::Error> {
        let mut output = Vec::with_capacity(events.len());
        if keylog.revision() != self.keylog_revision {
            self.keylog_revision = keylog.revision();
            self.sync_keylog(keylog, &mut output);
        }
        for record in events {
            self.process_event(record, frame_number, keylog, &mut output)?;
        }
        Ok(output)
    }

    pub(crate) fn flush(
        &mut self,
        trailing: Vec<TcpEventRecord>,
        frame_number: u64,
        keylog: &KeyLog,
    ) -> Result<Vec<TcpEventRecord>, provenance::Error> {
        let mut output = self.transform(trailing, frame_number, keylog)?;
        self.buffered_bytes = 0;
        let mut remaining: Vec<_> = self.conversations.drain().map(|(_, conv)| conv).collect();
        remaining.sort_by_key(|conv| conv.order);
        for mut conv in remaining {
            match &mut conv.phase {
                Phase::Detecting(detect) => match detect.try_activate(keylog) {
                    Some(DetectTransition::ToDecrypting(mut state)) => {
                        state.drain_all(&mut output);
                        state.flush_pending(&mut output);
                    }
                    _ => detect.flush_raw(&mut output),
                },
                Phase::Decrypting(state) => {
                    state.refresh_keys(keylog, &mut output);
                    state.flush_pending(&mut output);
                }
                Phase::Passthrough => {}
            }
        }
        Ok(output)
    }

    fn alloc_order(&mut self) -> u64 {
        let order = self.next_order;
        self.next_order = self.next_order.saturating_add(1);
        order
    }

    fn sync_keylog(&mut self, keylog: &KeyLog, output: &mut Vec<TcpEventRecord>) {
        let mut keys: Vec<_> = self
            .conversations
            .iter()
            .filter(|(_, conv)| !matches!(conv.phase, Phase::Passthrough))
            .map(|(key, conv)| (conv.order, key.clone()))
            .collect();
        keys.sort_unstable_by_key(|(order, _)| *order);
        for (_, key) in keys {
            let Some(prev) = self.conversations.get(&key).map(|conv| conv.retained_bytes) else {
                continue;
            };
            let remove = self
                .conversations
                .get_mut(&key)
                .is_some_and(|conv| conv.on_keylog_update(keylog, output));
            self.reconcile_budget(&key, prev, remove, output);
        }
    }

    fn process_event(
        &mut self,
        record: TcpEventRecord,
        frame_number: u64,
        keylog: &KeyLog,
        output: &mut Vec<TcpEventRecord>,
    ) -> Result<(), provenance::Error> {
        let flow = event_flow(&record.event).clone();
        let key = (CanonicalFlow::from_flow(&flow), record.generation);

        if !self.conversations.contains_key(&key) {
            match &record.event {
                TcpEvent::Data { bytes, .. } => {
                    if self.conversations.len() >= self.max_flows
                        && !self.evict_oldest_completed(None, output)
                    {
                        output.push(record);
                        return Ok(());
                    }
                    let initial_charge = event_charge(&record).saturating_add(bytes.len());
                    if !could_be_tls_handshake(bytes) {
                        let order = self.alloc_order();
                        self.conversations
                            .insert(key, Conversation::passthrough(order));
                        output.push(record);
                        return Ok(());
                    }
                    while self.buffered_bytes.saturating_add(initial_charge)
                        > self.max_buffered_bytes
                        && self.evict_oldest_completed(None, output)
                    {}
                    if self.buffered_bytes.saturating_add(initial_charge) > self.max_buffered_bytes
                    {
                        let order = self.alloc_order();
                        self.conversations
                            .insert(key, Conversation::passthrough(order));
                        output.push(record);
                        return Ok(());
                    }
                    let order = self.alloc_order();
                    self.conversations
                        .insert(key.clone(), Conversation::detecting(order, flow.clone()));
                }
                _ => {
                    output.push(record);
                    return Ok(());
                }
            }
        }

        let prev = self
            .conversations
            .get(&key)
            .expect("conversation inserted")
            .retained_bytes;
        let remove = {
            let conv = self
                .conversations
                .get_mut(&key)
                .expect("conversation inserted");
            conv.handle(record, frame_number, &flow, keylog, output)?
        };
        self.reconcile_budget(&key, prev, remove, output);
        Ok(())
    }

    fn evict_oldest_completed(
        &mut self,
        exclude: Option<&(CanonicalFlow, u64)>,
        output: &mut Vec<TcpEventRecord>,
    ) -> bool {
        let candidate = self
            .conversations
            .iter()
            .filter(|(key, conv)| conv.is_completed_for_eviction() && exclude != Some(*key))
            .min_by_key(|(_, conv)| conv.order)
            .map(|(key, _)| key.clone());
        let Some(key) = candidate else {
            return false;
        };
        if let Some(mut conv) = self.conversations.remove(&key) {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(conv.retained_bytes);
            conv.flush_completed(output);
        }
        true
    }

    fn reconcile_budget(
        &mut self,
        key: &(CanonicalFlow, u64),
        prev_bytes: usize,
        remove: bool,
        output: &mut Vec<TcpEventRecord>,
    ) {
        if remove {
            self.conversations.remove(key);
            self.buffered_bytes = self.buffered_bytes.saturating_sub(prev_bytes);
            return;
        }
        let Some(mut new_bytes) = self
            .conversations
            .get(key)
            .map(Conversation::compute_retained_bytes)
        else {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(prev_bytes);
            return;
        };
        let mut base = self.buffered_bytes.saturating_sub(prev_bytes);
        while base.saturating_add(new_bytes) > self.max_buffered_bytes
            && self.evict_oldest_completed(Some(key), output)
        {
            base = self.buffered_bytes.saturating_sub(prev_bytes);
        }
        if base.saturating_add(new_bytes) > self.max_buffered_bytes {
            let drop_conv = self
                .conversations
                .get_mut(key)
                .is_none_or(|conv| conv.enforce_budget_overflow(output));
            if drop_conv {
                self.conversations.remove(key);
                self.buffered_bytes = self.buffered_bytes.saturating_sub(prev_bytes);
                return;
            }
            new_bytes = self
                .conversations
                .get(key)
                .map_or(0, Conversation::compute_retained_bytes);
        }
        if let Some(conv) = self.conversations.get_mut(key) {
            conv.retained_bytes = new_bytes;
        }
        self.buffered_bytes = self
            .buffered_bytes
            .saturating_sub(prev_bytes)
            .saturating_add(new_bytes);
    }
}

fn could_be_tls_handshake(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bytes[0] != CONTENT_TYPE_HANDSHAKE {
        return false;
    }
    if bytes.len() >= 5 {
        return looks_like_record_start(bytes);
    }
    true
}

#[derive(Debug)]
struct Conversation {
    order: u64,
    retained_bytes: usize,
    phase: Phase,
}

#[derive(Debug)]
enum Phase {
    Passthrough,
    Detecting(Box<DetectingState>),
    Decrypting(Box<DecryptingState>),
}

impl Conversation {
    fn passthrough(order: u64) -> Self {
        Self {
            order,
            retained_bytes: 0,
            phase: Phase::Passthrough,
        }
    }

    fn detecting(order: u64, first_flow: ScopedFlowKey) -> Self {
        Self {
            order,
            retained_bytes: 0,
            phase: Phase::Detecting(Box::new(DetectingState::new(first_flow))),
        }
    }

    fn compute_retained_bytes(&self) -> usize {
        match &self.phase {
            Phase::Passthrough => 0,
            Phase::Detecting(detect) => detect.retained_bytes(),
            Phase::Decrypting(state) => state.retained_bytes(),
        }
    }

    fn is_completed_for_eviction(&self) -> bool {
        match &self.phase {
            Phase::Passthrough => false,
            Phase::Detecting(detect) => detect.is_completed_for_eviction(),
            Phase::Decrypting(state) => state.is_completed_for_eviction(),
        }
    }

    fn flush_completed(&mut self, output: &mut Vec<TcpEventRecord>) {
        match &mut self.phase {
            Phase::Passthrough => {}
            Phase::Detecting(detect) => detect.flush_raw(output),
            Phase::Decrypting(state) => state.flush_pending(output),
        }
    }

    fn enforce_budget_overflow(&mut self, output: &mut Vec<TcpEventRecord>) -> bool {
        match &mut self.phase {
            Phase::Passthrough => false,
            Phase::Detecting(detect) => {
                let both_closed = detect.first.closed && detect.reverse.closed;
                detect.flush_raw(output);
                self.phase = Phase::Passthrough;
                both_closed
            }
            Phase::Decrypting(state) => {
                state.drop_buffers_on_budget(output);
                state.is_complete()
            }
        }
    }

    fn on_keylog_update(&mut self, keylog: &KeyLog, output: &mut Vec<TcpEventRecord>) -> bool {
        match &mut self.phase {
            Phase::Passthrough => false,
            Phase::Detecting(detect) => {
                let Some(transition) = detect.try_activate(keylog) else {
                    return false;
                };
                self.apply_transition(transition, output)
            }
            Phase::Decrypting(state) => state.refresh_keys(keylog, output),
        }
    }

    /// Returns `true` when the conversation can be removed from the table.
    fn handle(
        &mut self,
        record: TcpEventRecord,
        frame_number: u64,
        flow: &ScopedFlowKey,
        keylog: &KeyLog,
        output: &mut Vec<TcpEventRecord>,
    ) -> Result<bool, provenance::Error> {
        match &mut self.phase {
            Phase::Passthrough => {
                let done = is_terminal(&record.event);
                output.push(record);
                Ok(done)
            }
            Phase::Detecting(detect) => {
                let transition = detect.handle(record, frame_number, flow, keylog)?;
                Ok(self.apply_transition(transition, output))
            }
            Phase::Decrypting(state) => state.handle(record, frame_number, flow, output),
        }
    }

    fn apply_transition(
        &mut self,
        transition: DetectTransition,
        output: &mut Vec<TcpEventRecord>,
    ) -> bool {
        match transition {
            DetectTransition::Stay => false,
            DetectTransition::ToPassthrough => {
                if let Phase::Detecting(detect) = &mut self.phase {
                    detect.flush_raw(output);
                }
                self.phase = Phase::Passthrough;
                false
            }
            DetectTransition::ToPassthroughAndRemove => {
                if let Phase::Detecting(detect) = &mut self.phase {
                    detect.flush_raw(output);
                }
                self.phase = Phase::Passthrough;
                true
            }
            DetectTransition::ToDecrypting(mut state) => {
                let done = state.drain_all(output);
                self.phase = Phase::Decrypting(state);
                done
            }
        }
    }
}

enum DetectTransition {
    Stay,
    ToPassthrough,
    ToPassthroughAndRemove,
    ToDecrypting(Box<DecryptingState>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Side {
    First,
    Reverse,
}

impl Side {
    const fn other(self) -> Self {
        match self {
            Self::First => Self::Reverse,
            Self::Reverse => Self::First,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct DetectingDirection {
    pub(super) record_buf: BytesMut,
    handshake_buf: BytesMut,
    pub(super) sources: SourceSpanQueue,
    total_buffered: usize,
    closed: bool,
}

#[derive(Debug)]
pub(super) enum PendingDecryptEvent {
    Record {
        side: Side,
        record: Record,
        sources: Option<SourceSet>,
        meta: TcpEventMeta,
    },
    Event(TcpEventRecord),
}

impl PendingDecryptEvent {
    fn charge(&self) -> usize {
        let payload = match self {
            Self::Record { record, .. } => record.body.len(),
            Self::Event(record) => event_payload_len(&record.event),
        };
        payload.saturating_add(size_of::<Self>())
    }
}

#[derive(Clone, Debug)]
pub(super) struct TcpEventMeta {
    pub(super) stream: u64,
    pub(super) generation: u64,
    pub(super) direction_generation: u64,
    pub(super) delivery_frame: u64,
    pub(super) flow: ScopedFlowKey,
    pub(super) sequence: u32,
}

#[derive(Debug)]
struct DetectingState {
    first_flow: ScopedFlowKey,
    first: DetectingDirection,
    reverse: DetectingDirection,
    raw_events: Vec<TcpEventRecord>,
    raw_events_bytes: usize,
    pending: Vec<PendingDecryptEvent>,
    pending_bytes: usize,
    client_side: Option<Side>,
    client_ech: bool,
    ech_probe_state: Option<(u64, usize, usize)>,
    client_random: Option<[u8; 32]>,
    server_random: Option<[u8; 32]>,
    selected_version: Option<u16>,
    cipher_suite: Option<u16>,
    alpn: Option<Bytes>,
    reset: bool,
}

impl DetectingState {
    fn new(first_flow: ScopedFlowKey) -> Self {
        Self {
            first_flow,
            first: DetectingDirection::default(),
            reverse: DetectingDirection::default(),
            raw_events: Vec::new(),
            raw_events_bytes: 0,
            pending: Vec::new(),
            pending_bytes: 0,
            client_side: None,
            client_ech: false,
            ech_probe_state: None,
            client_random: None,
            server_random: None,
            selected_version: None,
            cipher_suite: None,
            alpn: None,
            reset: false,
        }
    }

    fn is_completed_for_eviction(&self) -> bool {
        (self.first.closed && self.reverse.closed) || self.reset
    }

    fn retained_bytes(&self) -> usize {
        self.first
            .record_buf
            .len()
            .saturating_add(self.first.handshake_buf.len())
            .saturating_add(self.reverse.record_buf.len())
            .saturating_add(self.reverse.handshake_buf.len())
            .saturating_add(self.raw_events_bytes)
            .saturating_add(self.pending_bytes)
    }

    fn push_raw(&mut self, record: TcpEventRecord) {
        self.raw_events_bytes = self.raw_events_bytes.saturating_add(event_charge(&record));
        self.raw_events.push(record);
    }

    fn push_pending(&mut self, item: PendingDecryptEvent) {
        self.pending_bytes = self.pending_bytes.saturating_add(item.charge());
        self.pending.push(item);
    }

    fn side_of(&self, flow: &ScopedFlowKey) -> Side {
        if *flow == self.first_flow {
            Side::First
        } else {
            Side::Reverse
        }
    }

    fn dir(&mut self, side: Side) -> &mut DetectingDirection {
        match side {
            Side::First => &mut self.first,
            Side::Reverse => &mut self.reverse,
        }
    }

    fn flush_raw(&mut self, output: &mut Vec<TcpEventRecord>) {
        self.raw_events_bytes = 0;
        self.pending.clear();
        self.pending_bytes = 0;
        output.append(&mut self.raw_events);
    }

    fn handle(
        &mut self,
        mut record: TcpEventRecord,
        frame_number: u64,
        flow: &ScopedFlowKey,
        keylog: &KeyLog,
    ) -> Result<DetectTransition, provenance::Error> {
        if record.delivery_frame.is_none() {
            record.delivery_frame = Some(frame_number);
        }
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
                let dir = self.dir(side);
                dir.total_buffered = dir.total_buffered.saturating_add(bytes.len());
                if dir.total_buffered > MAX_DIRECTION_BUFFER {
                    self.push_raw(record);
                    return Ok(DetectTransition::ToPassthrough);
                }
                dir.record_buf.extend_from_slice(bytes);
                dir.sources.push(bytes.len(), sources);
                self.push_raw(record);

                if !self.parse_direction(side, &meta)? {
                    return Ok(DetectTransition::ToPassthrough);
                }
                if let Some(state) = self.try_activate(keylog) {
                    return Ok(state);
                }
                Ok(DetectTransition::Stay)
            }
            TcpEvent::Closed { reset, .. } => {
                let is_reset = *reset;
                self.reset |= is_reset;
                self.dir(side).closed = true;
                self.push_raw(record.clone());
                self.push_pending(PendingDecryptEvent::Event(record));
                let has_both_hellos = self.client_random.is_some() && self.server_random.is_some();
                let both_closed = self.first.closed && self.reverse.closed;
                if !has_both_hellos && (both_closed || is_reset) {
                    return Ok(DetectTransition::ToPassthroughAndRemove);
                }
                Ok(DetectTransition::Stay)
            }
            TcpEvent::Evicted { .. } => {
                self.push_raw(record);
                Ok(DetectTransition::ToPassthroughAndRemove)
            }
            TcpEvent::Gap { .. } => {
                self.push_raw(record);
                Ok(DetectTransition::ToPassthrough)
            }
            TcpEvent::Retransmission { .. } => {
                self.push_raw(record.clone());
                self.push_pending(PendingDecryptEvent::Event(record));
                Ok(DetectTransition::Stay)
            }
        }
    }

    /// Returns `Ok(false)` if the stream is not valid TLS and should fall back to passthrough.
    fn parse_direction(
        &mut self,
        side: Side,
        meta: &TcpEventMeta,
    ) -> Result<bool, provenance::Error> {
        loop {
            let parsed = {
                let dir = self.dir(side);
                if dir.record_buf.is_empty() {
                    return Ok(true);
                }
                if dir.record_buf.len() >= 5 && !looks_like_record_start(&dir.record_buf) {
                    return Ok(false);
                }
                parse_record(&dir.record_buf)
            };
            match parsed {
                Outcome::Complete { consumed, value } => {
                    let record_sources = {
                        let dir = self.dir(side);
                        dir.record_buf.advance(consumed);
                        dir.sources.take(consumed)?
                    };
                    if !self.process_handshake_record(side, value, record_sources, meta) {
                        return Ok(false);
                    }
                }
                Outcome::NeedMore { .. } => return Ok(true),
                Outcome::Malformed(_) => return Ok(false),
            }
        }
    }

    fn process_handshake_record(
        &mut self,
        side: Side,
        record: Record,
        sources: Option<SourceSet>,
        meta: &TcpEventMeta,
    ) -> bool {
        let already_have_both = self.client_random.is_some() && self.server_random.is_some();
        if already_have_both {
            self.push_pending(PendingDecryptEvent::Record {
                side,
                record,
                sources,
                meta: meta.clone(),
            });
            return true;
        }
        match record.content_type {
            CONTENT_TYPE_HANDSHAKE => {
                {
                    let dir = self.dir(side);
                    if dir.handshake_buf.len().saturating_add(record.body.len())
                        > MAX_DIRECTION_BUFFER
                    {
                        return false;
                    }
                    dir.handshake_buf.extend_from_slice(&record.body);
                }
                loop {
                    let outcome = parse_handshake(&self.dir(side).handshake_buf);
                    match outcome {
                        Outcome::Complete { consumed, value } => {
                            self.dir(side).handshake_buf.advance(consumed);
                            match value {
                                Handshake::ClientHello(hello) => {
                                    self.client_side.get_or_insert(side);
                                    self.client_ech |= hello.ech;
                                    self.client_random.get_or_insert(hello.random);
                                }
                                Handshake::ServerHello(hello) => {
                                    if !hello.is_hello_retry_request {
                                        self.client_side.get_or_insert_with(|| side.other());
                                        self.server_random = Some(hello.random);
                                        self.selected_version = Some(hello.selected_version);
                                        self.cipher_suite = Some(hello.cipher_suite);
                                        if hello.alpn_raw.is_some() {
                                            self.alpn = hello.alpn_raw;
                                        }
                                    }
                                }
                                Handshake::Other { .. } => {}
                            }
                        }
                        Outcome::NeedMore { .. } => break,
                        Outcome::Malformed(_) => return false,
                    }
                }
                true
            }
            CONTENT_TYPE_CHANGE_CIPHER_SPEC
            | CONTENT_TYPE_APPLICATION_DATA
            | CONTENT_TYPE_ALERT => {
                self.push_pending(PendingDecryptEvent::Record {
                    side,
                    record,
                    sources,
                    meta: meta.clone(),
                });
                true
            }
            _ => false,
        }
    }

    fn try_activate(&mut self, keylog: &KeyLog) -> Option<DetectTransition> {
        let client_random = self.client_random?;
        let server_random = self.server_random?;
        let version = self.selected_version?;
        let cipher_suite = self.cipher_suite?;
        let client_side = self.client_side?;

        let (client_dir, server_dir) = match version {
            TLS_VERSION_13 => {
                let Some(suite) = Tls13Suite::from_cipher_suite(cipher_suite) else {
                    return Some(self.passthrough_transition());
                };
                let lookup_tls13 = |random: &[u8; 32]| {
                    let c_early = keylog
                        .get(random, Label::Early)
                        .and_then(|s| Tls13Cipher::new(suite, s).ok());
                    let c_hs = keylog
                        .get(random, Label::ClientHandshake)
                        .and_then(|s| Tls13Cipher::new(suite, s).ok());
                    let s_hs = keylog
                        .get(random, Label::ServerHandshake)
                        .and_then(|s| Tls13Cipher::new(suite, s).ok());
                    let c_app = keylog
                        .get(random, Label::ClientTraffic)
                        .and_then(|s| Tls13Cipher::new(suite, s).ok());
                    let s_app = keylog
                        .get(random, Label::ServerTraffic)
                        .and_then(|s| Tls13Cipher::new(suite, s).ok());
                    (c_early, c_hs, s_hs, c_app, s_app)
                };
                let mut active_random = client_random;
                let (mut c_early, mut c_hs, mut s_hs, mut c_app, mut s_app) =
                    lookup_tls13(&active_random);
                if c_early.is_none()
                    && c_app.is_none()
                    && s_app.is_none()
                    && c_hs.is_none()
                    && s_hs.is_none()
                {
                    if !self.client_ech || keylog.is_empty() {
                        return None;
                    }
                    let mut client_records = Vec::new();
                    let mut server_records = Vec::new();
                    for item in &self.pending {
                        let PendingDecryptEvent::Record { side, record, .. } = item else {
                            continue;
                        };
                        if record.content_type != CONTENT_TYPE_APPLICATION_DATA {
                            continue;
                        }
                        if *side == client_side {
                            if client_records.len() < MAX_ECH_TRIAL_RECORDS_PER_SIDE {
                                client_records.push(record);
                            }
                        } else if server_records.len() < MAX_ECH_TRIAL_RECORDS_PER_SIDE {
                            server_records.push(record);
                        }
                    }
                    if client_records.is_empty() && server_records.is_empty() {
                        return None;
                    }
                    let probe_state = (
                        keylog.revision(),
                        client_records.len(),
                        server_records.len(),
                    );
                    if self.ech_probe_state == Some(probe_state) {
                        return None;
                    }
                    self.ech_probe_state = Some(probe_state);
                    let inner_random =
                        resolve_tls13_ech_random(keylog, suite, &client_records, &server_records)?;
                    self.client_random = Some(inner_random);
                    active_random = inner_random;
                    (c_early, c_hs, s_hs, c_app, s_app) = lookup_tls13(&active_random);
                    if c_early.is_none()
                        && c_app.is_none()
                        && s_app.is_none()
                        && c_hs.is_none()
                        && s_hs.is_none()
                    {
                        return None;
                    }
                }
                (
                    DirectionCipher::Tls13(Box::new(Tls13Direction::new(
                        suite,
                        active_random,
                        true,
                        c_early,
                        c_hs,
                        c_app,
                    ))),
                    DirectionCipher::Tls13(Box::new(Tls13Direction::new(
                        suite,
                        active_random,
                        false,
                        None,
                        s_hs,
                        s_app,
                    ))),
                )
            }
            TLS_VERSION_12 => {
                let Some(suite) = Tls12Suite::from_cipher_suite(cipher_suite) else {
                    return Some(self.passthrough_transition());
                };
                let master = keylog.get(&client_random, Label::ClientRandom)?;
                let Ok((c_cipher, s_cipher)) =
                    Tls12Cipher::derive_pair(suite, master, &client_random, &server_random)
                else {
                    return Some(self.passthrough_transition());
                };
                (
                    DirectionCipher::Tls12(Box::new(Tls12Direction::new(c_cipher))),
                    DirectionCipher::Tls12(Box::new(Tls12Direction::new(s_cipher))),
                )
            }
            _ => return Some(self.passthrough_transition()),
        };

        let (first_cipher, reverse_cipher) = match client_side {
            Side::First => (client_dir, server_dir),
            Side::Reverse => (server_dir, client_dir),
        };

        let pending = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        self.raw_events.clear();
        self.raw_events_bytes = 0;

        Some(DetectTransition::ToDecrypting(Box::new(
            DecryptingState::new(
                self.first_flow.clone(),
                client_side,
                &mut self.first,
                &mut self.reverse,
                first_cipher,
                reverse_cipher,
                pending,
                self.alpn.clone(),
            ),
        )))
    }

    fn passthrough_transition(&self) -> DetectTransition {
        if self.first.closed && self.reverse.closed {
            DetectTransition::ToPassthroughAndRemove
        } else {
            DetectTransition::ToPassthrough
        }
    }
}
