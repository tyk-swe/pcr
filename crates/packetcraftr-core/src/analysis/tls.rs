// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! TLS handshake assembly over reassembled TCP streams.
//!
//! ```text
//!                            Event::Data (per direction, after dedup)
//!                                          │
//!                    ┌─────────────────────▼─────────────────────┐
//!                    │  record framing  ≤ 1 record held unframed │
//!                    │  handshake bodies concatenated per side   │
//!                    │  client: 1 change_cipher_spec skipped     │
//!                    │  server: buffering stops at ServerHello   │
//!                    └─────────────────────┬─────────────────────┘
//!                                          │
//!   ┌──────────────────────────────────────┴──────────────────────────────┐
//!   │                             in flight                               │
//!   └──┬────────────┬─────────────┬────────────┬────────────┬─────────────┘
//!      │            │             │            │            │
//!      │ both hellos│ HelloRetry  │ fatal      │ unparsable │ Gap/Evicted,
//!      │ (not HRR)  │ then FIN/RST│ alert      │ or buffer  │ ceiling, or
//!      │            │             │            │ ceiling    │ terminal SH only
//!      ▼            ▼             ▼            ▼            ▼
//!   complete      retry         alert      malformed       gap
//!
//!      ClientHello then FIN/RST ─▶ client_only
//!      capture ends in flight   ─▶ truncated
//! ```
//!
//! Fingerprints are advisory: every byte they are computed from is chosen by the peer.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

use crate::analysis::ScopedFlowKey;
use crate::analysis::conversation_index::CanonicalFlow;
use crate::analysis::pipeline::{FrameRecord, Summary as RunSummary, TcpEventRecord};
use crate::analysis::reassembly::tcp::Event as TcpEvent;
use crate::analysis::session::{Collector as SessionCollector, CollectorNeeds};
use crate::error::BoundaryError;
use crate::protocol::transport::Tcp;

mod limits;
mod live;
mod selector;
mod session;

pub use limits::{Limits, MAX_DIRECTION_BUFFER};
pub use selector::{Selector, SniPattern};
pub use session::{
    ALERT_LEVEL_FATAL, ALERT_LEVEL_WARNING, Alert, ClientSummary, MAX_ALERTS, ServerSummary,
    Session, Status,
};

use live::{Live, Verdict};

/// QUIC's HTTPS port: its TLS 1.3 handshakes are counted, not read.
const QUIC_UDP_PORT: u16 = 443;

const REASON_REASSEMBLY_GAP: &str = "TCP reassembly reported missing handshake bytes";
const REASON_FLOW_EVICTED: &str = "the TCP flow was evicted before the handshake finished";
const REASON_SESSION_LIMIT: &str = "the session table reached its ceiling";
const REASON_AGGREGATE_LIMIT: &str = "the aggregate handshake buffer reached its ceiling";
const REASON_TRUNCATED: &str = "the capture ended while the handshake was in flight";
const REASON_NO_CLIENT_HELLO: &str = "no ClientHello observed";

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SessionEvent {
    /// 1-based capture frame whose arrival ended the session.
    pub number: u64,
    pub session: Session,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub clock: crate::analysis::ClockReport,
    pub sessions: u64,
    pub by_status: BTreeMap<Status, u64>,
    /// TCP conversations this collector saw, whether or not they carried TLS.
    pub tcp_streams: u64,
    pub evicted_sessions: u64,
    pub buffer_limit_hits: u64,
    pub udp_443_frames: u64,
}

#[derive(Debug)]
struct Entry {
    order: u64,
    state: Tracked,
}

#[derive(Debug)]
// Closed + SYN -> absent -> fresh Live/deduplicator. Never reopen from stale buffered bytes.
enum Tracked {
    Live(Box<Live>),
    /// Terminal: new bytes on the four-tuple are ignored until a SYN retires the entry.
    Closed,
}

#[derive(Debug)]
pub struct Collector {
    limits: Limits,
    keylog: crate::analysis::keylog::KeyLog,
    keylog_revision: u64,
    entries: HashMap<CanonicalFlow, Entry>,
    order: BTreeMap<u64, CanonicalFlow>,
    seen_streams: HashSet<u64>,
    next_order: u64,
    next_session: u64,
    buffered_bytes: usize,
    summary: Summary,
}

impl Collector {
    pub fn new(limits: Limits) -> Result<Self, crate::analysis::Error> {
        limits.validate()?;
        Ok(Self {
            limits,
            keylog: crate::analysis::keylog::KeyLog::new(),
            keylog_revision: 0,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            seen_streams: HashSet::new(),
            next_order: 0,
            next_session: 0,
            buffered_bytes: 0,
            summary: Summary::default(),
        })
    }

    pub fn append_keylog(&mut self, bytes: &[u8], finish: bool) -> crate::analysis::keylog::Import {
        self.keylog.append(bytes, finish)
    }

    pub fn observe(&mut self, record: &FrameRecord<'_>) -> Vec<SessionEvent> {
        for secrets in record.tls_secrets {
            self.keylog.append(secrets, true);
        }
        let mut events = Vec::new();
        self.retry_crypto_activation(record.number, &mut events);
        if let Some(conversation) = record.udp.and_then(|view| view.conversation)
            && let flow = conversation.flow
            && (flow.flow.source_port == QUIC_UDP_PORT
                || flow.flow.destination_port == QUIC_UDP_PORT)
        {
            self.summary.udp_443_frames = self.summary.udp_443_frames.saturating_add(1);
        }
        // Expiry and replacement events precede current data and must retain their ordering.
        let current_flow = record
            .tcp
            .and_then(|view| view.conversation)
            .map(|stream| stream.flow);
        let last_data = record.tcp_events.iter().rposition(
            |event| matches!(&event.event, TcpEvent::Data { flow, .. } if Some(flow) == current_flow),
        );
        let deferred_close = last_data.and_then(|data| {
            record
                .tcp_events
                .iter()
                .enumerate()
                .find_map(|(index, event)| {
                    (index > data
                        && matches!(&event.event, TcpEvent::Closed { flow, reset: false }
                    if Some(flow) == current_flow))
                    .then_some(index)
                })
        });
        self.fold_reassembly_events(
            record.tcp_events,
            record.number,
            deferred_close,
            &mut events,
        );

        let Some(tcp) = record.tcp else { return events };
        let Some(conversation) = tcp.conversation else {
            return events;
        };
        let flow = conversation.flow;
        let stream = conversation.index;
        self.note_stream(stream);
        let key = CanonicalFlow::from_flow(flow);
        if tcp.header.flags & Tcp::SYN != 0 {
            self.discard_closed(&key);
        }

        // Tracked from its first frame, payload or not, because that frame elects the client.
        match self.entries.get(&key) {
            Some(Entry {
                state: Tracked::Closed,
                ..
            }) => return events,
            Some(_) => {}
            None => self.track(
                &key,
                stream,
                flow.clone(),
                record
                    .scope_definition(flow.scope)
                    .expect("indexed scope exists")
                    .clone(),
                &mut events,
            ),
        }
        if let Some(live) = self.live_mut(&key) {
            live.note_frame(Some(record.timestamp));
        }
        self.fold_deliveries(record, &key, &mut events);
        if let Some(close) = deferred_close.and_then(|index| record.tcp_events.get(index)) {
            self.fold_reassembly_events(
                std::slice::from_ref(close),
                record.number,
                None,
                &mut events,
            );
        }
        events
    }

    #[must_use]
    pub fn finish(self, summary: &RunSummary) -> (Vec<SessionEvent>, Summary) {
        let mut events = Vec::new();
        let summary = self
            .finalize(
                summary,
                || Ok(()),
                |batch| {
                    events.extend(batch);
                    Ok(())
                },
            )
            .expect("uncontrolled collection cannot fail");
        (events, summary)
    }

    fn finalize(
        mut self,
        summary: &RunSummary,
        mut check: impl FnMut() -> Result<(), BoundaryError>,
        mut emit: impl FnMut(Vec<SessionEvent>) -> Result<(), BoundaryError>,
    ) -> Result<Summary, BoundaryError> {
        check()?;
        for secrets in &summary.trailing_tls_secrets {
            self.keylog.append(secrets, true);
        }
        let mut activated_events = Vec::new();
        self.retry_crypto_activation(summary.frames_read, &mut activated_events);
        if !activated_events.is_empty() {
            emit(activated_events)?;
        }
        let trailing = &summary.trailing_tcp_events;
        for event in trailing {
            check()?;
            let mut events = Vec::new();
            if let TcpEvent::Gap { flow, .. } = &event.event {
                let key = CanonicalFlow::from_flow(flow);
                let number = self.last_frame(&key);
                let (status, reason) = if self
                    .live_mut(&key)
                    .is_some_and(|live| live.has_both_hellos())
                {
                    (Status::Complete, None)
                } else {
                    (Status::Gap, Some(REASON_REASSEMBLY_GAP.to_owned()))
                };
                self.retire(&key, status, reason, number, &mut events);
            }
            emit(events)?;
        }
        while let Some((_, key)) = self.order.pop_first() {
            check()?;
            let mut events = Vec::new();
            let number = self.last_frame(&key);
            let (status, reason) = if self
                .live_mut(&key)
                .is_some_and(|live| live.has_both_hellos())
            {
                (Status::Complete, None)
            } else if self
                .live_mut(&key)
                .is_some_and(|live| live.awaiting_client_hello())
            {
                (Status::Gap, Some(REASON_NO_CLIENT_HELLO.to_owned()))
            } else {
                (Status::Truncated, Some(REASON_TRUNCATED.to_owned()))
            };
            self.retire(&key, status, reason, number, &mut events);
            emit(events)?;
        }
        debug_assert_eq!(
            self.buffered_bytes, 0,
            "terminal paths release every handshake charge"
        );
        self.summary.clock = summary.clock.clone();
        self.summary.tcp_streams = self.seen_streams.len() as u64;
        check()?;
        Ok(self.summary)
    }

    /// Gap outranks close, which outranks eviction; a reset produces both close and eviction.
    fn fold_reassembly_events(
        &mut self,
        tcp_events: &[TcpEventRecord],
        number: u64,
        deferred_close: Option<usize>,
        events: &mut Vec<SessionEvent>,
    ) {
        for event in tcp_events {
            if let TcpEvent::Gap { flow, .. } = &event.event {
                let key = CanonicalFlow::from_flow(flow);
                let (status, reason) = if self
                    .live_mut(&key)
                    .is_some_and(|live| live.has_both_hellos())
                {
                    (Status::Complete, None)
                } else {
                    (Status::Gap, Some(REASON_REASSEMBLY_GAP.to_owned()))
                };
                self.retire(&key, status, reason, number, events);
            }
        }
        for (index, record) in tcp_events.iter().enumerate() {
            if deferred_close == Some(index) {
                continue;
            }
            if let TcpEvent::Closed { flow, .. } = &record.event {
                let key = CanonicalFlow::from_flow(flow);
                let Some(live) = self.live_mut(&key) else {
                    continue;
                };
                if live.has_pending_encrypted() {
                    continue;
                }
                let status = live.close_status();
                let Some(status) = status else {
                    self.discard(&key);
                    continue;
                };
                let reason = (status == Status::Gap).then(|| REASON_NO_CLIENT_HELLO.to_owned());
                self.retire(&key, status, reason, number, events);
            }
        }
        for record in tcp_events {
            if let TcpEvent::Evicted { flow, .. } = &record.event {
                let key = CanonicalFlow::from_flow(flow);
                let Some(live) = self.live_mut(&key) else {
                    self.discard_closed(&key);
                    continue;
                };
                let (status, reason) = if live.has_both_hellos() {
                    (Status::Complete, None)
                } else {
                    (Status::Gap, Some(REASON_FLOW_EVICTED.to_owned()))
                };
                self.retire(&key, status, reason, number, events);
                self.discard_closed(&key);
            }
        }
    }

    fn fold_deliveries(
        &mut self,
        record: &FrameRecord<'_>,
        key: &CanonicalFlow,
        events: &mut Vec<SessionEvent>,
    ) {
        let ceiling = MAX_DIRECTION_BUFFER;
        for event in record.tcp_events {
            let TcpEvent::Data {
                flow: sender,
                bytes,
                sources,
                ..
            } = &event.event
            else {
                continue;
            };
            if bytes.is_empty() {
                continue;
            }
            let Some(live) = self.live_mut(key) else {
                return;
            };
            let Some(direction) = live.direction_of(sender) else {
                continue;
            };
            live.note_sources(sources);
            let payload = bytes;
            let Some(charge) = live.retainable(direction, payload.len(), ceiling) else {
                continue;
            };
            live.note_delivery(record.number);

            // Room is made before buffering, so the aggregate ceiling is never exceeded.
            while self.buffered_bytes.saturating_add(charge) > self.limits.max_buffered_bytes
                && self.evict_oldest(Some(key), REASON_AGGREGATE_LIMIT, events)
            {}
            if self.buffered_bytes.saturating_add(charge) > self.limits.max_buffered_bytes {
                let complete = self
                    .live_mut(key)
                    .is_some_and(|live| live.has_both_hellos());
                let (status, reason) = if complete {
                    (Status::Complete, None)
                } else {
                    (Status::Gap, Some(REASON_AGGREGATE_LIMIT.to_owned()))
                };
                if self.retire(key, status, reason, record.number, events) && !complete {
                    self.summary.evicted_sessions = self.summary.evicted_sessions.saturating_add(1);
                }
                return;
            }

            let mut limit_hits = 0;
            let keylog = &self.keylog;
            let Some(Entry {
                state: Tracked::Live(live),
                ..
            }) = self.entries.get_mut(key)
            else {
                return;
            };
            let before = live.buffered();
            let verdict = live.feed(direction, payload, ceiling, &mut limit_hits, keylog);
            let after = live.buffered();
            self.buffered_bytes = self
                .buffered_bytes
                .saturating_sub(before)
                .saturating_add(after);
            self.summary.buffer_limit_hits =
                self.summary.buffer_limit_hits.saturating_add(limit_hits);
            if let Verdict::Finished { status, reason } = verdict {
                self.retire(key, status, reason, record.number, events);
            } else if self.buffered_bytes > self.limits.max_buffered_bytes {
                while self.buffered_bytes > self.limits.max_buffered_bytes
                    && self.evict_oldest(Some(key), REASON_AGGREGATE_LIMIT, events)
                {
                }
                if self.buffered_bytes > self.limits.max_buffered_bytes {
                    let complete = self
                        .live_mut(key)
                        .is_some_and(|live| live.has_both_hellos());
                    let (status, reason) = if complete {
                        (Status::Complete, None)
                    } else {
                        (Status::Gap, Some(REASON_AGGREGATE_LIMIT.to_owned()))
                    };
                    if self.retire(key, status, reason, record.number, events) && !complete {
                        self.summary.evicted_sessions =
                            self.summary.evicted_sessions.saturating_add(1);
                    }
                    return;
                }
            }
        }
    }

    fn retry_crypto_activation(&mut self, number: u64, events: &mut Vec<SessionEvent>) {
        let revision = self.keylog.revision();
        if revision == self.keylog_revision {
            return;
        }
        self.keylog_revision = revision;
        let keys: Vec<_> = self.order.values().cloned().collect();
        for key in keys {
            let mut limit_hits = 0;
            let keylog = &self.keylog;
            let Some(Entry {
                state: Tracked::Live(live),
                ..
            }) = self.entries.get_mut(&key)
            else {
                continue;
            };
            let before = live.buffered();
            let verdict = live.retry_activate_crypto(keylog, MAX_DIRECTION_BUFFER, &mut limit_hits);
            let after = live.buffered();
            self.buffered_bytes = self
                .buffered_bytes
                .saturating_sub(before)
                .saturating_add(after);
            self.summary.buffer_limit_hits =
                self.summary.buffer_limit_hits.saturating_add(limit_hits);
            if let Verdict::Finished { status, reason } = verdict {
                self.retire(&key, status, reason, number, events);
            }
        }
    }

    fn live_mut(&mut self, key: &CanonicalFlow) -> Option<&mut Live> {
        match self.entries.get_mut(key) {
            Some(Entry {
                state: Tracked::Live(live),
                ..
            }) => Some(live),
            _ => None,
        }
    }

    fn last_frame(&self, key: &CanonicalFlow) -> u64 {
        match self.entries.get(key) {
            Some(Entry {
                state: Tracked::Live(live),
                ..
            }) => live.last_frame(),
            _ => 0,
        }
    }

    fn track(
        &mut self,
        key: &CanonicalFlow,
        stream: u64,
        flow: ScopedFlowKey,
        scope: crate::analysis::scope::Definition,
        events: &mut Vec<SessionEvent>,
    ) {
        while self.entries.len() >= self.limits.max_sessions {
            if !self.evict_oldest(Some(key), REASON_SESSION_LIMIT, events) {
                break;
            }
        }
        let order = self.next_order;
        self.next_order = self.next_order.saturating_add(1);
        self.order.insert(order, key.clone());
        self.entries.insert(
            key.clone(),
            Entry {
                order,
                state: Tracked::Live(Box::new(Live::new(stream, flow, scope))),
            },
        );
    }

    /// Filtering can expose older indices after newer ones, in either direction.
    fn note_stream(&mut self, stream: u64) {
        self.seen_streams.insert(stream);
    }

    fn evict_oldest(
        &mut self,
        protect: Option<&CanonicalFlow>,
        reason: &str,
        events: &mut Vec<SessionEvent>,
    ) -> bool {
        let candidate = self
            .order
            .iter()
            .find(|(_, key)| Some(*key) != protect)
            .map(|(order, key)| (*order, key.clone()));
        let Some((order, key)) = candidate else {
            return false;
        };
        self.order.remove(&order);
        let Some(entry) = self.entries.remove(&key) else {
            return true;
        };
        if let Tracked::Live(live) = entry.state {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(live.buffered());
            if live.is_session() {
                let number = live.last_frame();
                let (status, emit_reason) = if live.has_both_hellos() {
                    (Status::Complete, None)
                } else {
                    self.summary.evicted_sessions = self.summary.evicted_sessions.saturating_add(1);
                    (Status::Gap, Some(reason.to_owned()))
                };
                self.emit(*live, status, emit_reason, number, events);
            }
        }
        true
    }

    fn retire(
        &mut self,
        key: &CanonicalFlow,
        status: Status,
        reason: Option<String>,
        number: u64,
        events: &mut Vec<SessionEvent>,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(key) else {
            return false;
        };
        let Tracked::Live(live) = std::mem::replace(&mut entry.state, Tracked::Closed) else {
            return false;
        };
        self.buffered_bytes = self.buffered_bytes.saturating_sub(live.buffered());
        if !live.is_session() {
            self.forget(key);
            return false;
        }
        self.emit(*live, status, reason, number, events);
        true
    }

    fn forget(&mut self, key: &CanonicalFlow) {
        if let Some(entry) = self.entries.remove(key) {
            self.order.remove(&entry.order);
        }
    }

    fn emit(
        &mut self,
        live: Live,
        status: Status,
        reason: Option<String>,
        number: u64,
        events: &mut Vec<SessionEvent>,
    ) {
        let index = self.next_session;
        self.next_session = self.next_session.saturating_add(1);
        self.summary.sessions = self.summary.sessions.saturating_add(1);
        let by_status = self.summary.by_status.entry(status).or_default();
        *by_status = by_status.saturating_add(1);
        events.push(SessionEvent {
            number,
            session: live.into_session(index, status, reason),
        });
    }

    fn discard(&mut self, key: &CanonicalFlow) {
        if let Some(entry) = self.entries.get_mut(key)
            && let Tracked::Live(live) = std::mem::replace(&mut entry.state, Tracked::Closed)
        {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(live.buffered());
            if !live.is_session() {
                self.forget(key);
            }
        }
    }

    fn discard_closed(&mut self, key: &CanonicalFlow) {
        if matches!(
            self.entries.get(key),
            Some(Entry {
                state: Tracked::Closed,
                ..
            })
        ) {
            self.forget(key);
        }
    }
}

impl SessionCollector for Collector {
    type Event = SessionEvent;
    type Summary = Summary;

    /// Without UDP indexes, `udp_443_frames` silently reports zero.
    fn needs(&self) -> CollectorNeeds {
        CollectorNeeds {
            tcp_stream: true,
            udp_stream: true,
            tcp_events: true,
            ..CollectorNeeds::default()
        }
    }

    fn observe(
        &mut self,
        record: &FrameRecord<'_>,
        _deadline: &crate::budget::Deadline,
    ) -> Result<Vec<SessionEvent>, BoundaryError> {
        Ok(Self::observe(self, record))
    }

    fn finish(
        self,
        run: &RunSummary,
        deadline: &crate::budget::Deadline,
        event_sink: &mut dyn FnMut(SessionEvent) -> Result<(), BoundaryError>,
    ) -> Result<Summary, BoundaryError> {
        self.finalize(
            run,
            || super::session::check(deadline),
            |events| super::session::deliver(deadline, events, event_sink),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::Builder;
    use crate::capture_file::{Format, Reader, Writer};
    use crate::frame::{Frame, LinkType};
    use crate::layer::Raw;
    use crate::packet::Packet;
    use crate::protocol::application::tls::{CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE};
    use crate::protocol::builtin;
    use crate::protocol::network::Ipv4;
    use live::Side;
    use std::io::Cursor;
    use std::time::{Duration, UNIX_EPOCH};

    const FATAL: Alert = Alert {
        level: ALERT_LEVEL_FATAL,
        description: 40,
    };
    const WARNING: Alert = Alert {
        level: ALERT_LEVEL_WARNING,
        description: 100,
    };

    fn record(content_type: u8, body: &[u8]) -> Vec<u8> {
        [
            &[content_type, 3, 3],
            u16::try_from(body.len()).unwrap().to_be_bytes().as_slice(),
            body,
        ]
        .concat()
    }

    fn capture(deliveries: &[(Side, &[u8])]) -> Vec<u8> {
        let body = [&[3, 3][..], &[0; 32], &[0, 0, 2, 0, 0x2f, 1, 0]].concat();
        let hello = record(
            CONTENT_TYPE_HANDSHAKE,
            &[&[1, 0, 0, 41], body.as_slice()].concat(),
        );
        let segments = std::iter::once((Side::First, hello.as_slice(), Tcp::ACK))
            .chain(
                deliveries
                    .iter()
                    .map(|(side, bytes)| (*side, *bytes, Tcp::ACK)),
            )
            .chain(std::iter::once((Side::First, &[][..], Tcp::FIN | Tcp::ACK)));
        let builder = Builder::new(builtin::registry());
        let mut writer = Writer::new(Vec::new(), Format::Pcap, LinkType::IPV4).unwrap();
        let mut sequences = [1, 1];
        for (index, (side, payload, flags)) in segments.enumerate() {
            let (source, destination, source_port, destination_port, direction) = match side {
                Side::First => ("192.0.2.1", "192.0.2.2", 50000, 443, 0),
                Side::Reverse => ("192.0.2.2", "192.0.2.1", 443, 50000, 1),
            };
            let mut packet = Packet::default();
            packet
                .push(Ipv4 {
                    source: source.parse().unwrap(),
                    destination: destination.parse().unwrap(),
                    ..Default::default()
                })
                .push(Tcp {
                    source_port,
                    destination_port,
                    sequence: sequences[direction],
                    flags,
                    ..Default::default()
                })
                .push(Raw::new(payload.to_vec()));
            sequences[direction] += u32::try_from(payload.len()).unwrap();
            let built = builder
                .build(packet, Default::default(), Default::default())
                .unwrap();
            writer
                .write_frame(
                    &Frame::new(
                        Some(UNIX_EPOCH + Duration::from_secs(index as u64 + 1)),
                        LinkType::IPV4,
                        built.bytes,
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        writer.into_inner()
    }

    fn analyze(bytes: &[u8], limits: Limits) -> (Vec<SessionEvent>, Summary) {
        let mut reader = Reader::with_limits(Cursor::new(bytes), Default::default()).unwrap();
        let collector = Collector::new(limits).unwrap();
        let session =
            crate::analysis::Session::new(builtin::registry(), Default::default(), collector);
        let mut events = Vec::new();
        let outcome = session
            .run(
                &mut reader,
                |_| Ok(()),
                |event| {
                    events.push(event);
                    Ok(())
                },
            )
            .unwrap();
        (events, outcome.summary)
    }

    #[test]
    fn server_hello_before_client_hello_still_completes() {
        let capture = include_bytes!("../../../../examples/captures/tls-handshake.pcapng");
        let (original, _) = analyze(capture, Limits::default());
        let mut reader = Reader::with_limits(Cursor::new(capture), Default::default()).unwrap();
        let mut frames = Vec::new();
        while let Some(frame) = reader.next_frame().unwrap() {
            frames.push(frame);
        }
        frames.swap(3, 4);
        let link_type = frames[0].link_type;
        let mut writer = Writer::new(Vec::new(), Format::PcapNg, link_type).unwrap();
        for frame in &frames {
            writer.write_frame(frame).unwrap();
        }
        let (events, summary) = analyze(&writer.into_inner(), Limits::default());
        let [event] = events.as_slice() else {
            panic!("expected one TLS session, found {events:?}");
        };
        assert_eq!(event.session.status, Status::Complete);
        assert_eq!(summary.by_status.get(&Status::Complete), Some(&1));
        assert_eq!(event.session.client, original[0].session.client);
        assert_eq!(event.session.server, original[0].session.server);
        assert_eq!(
            event.session.handshake_rtt_ms,
            original[0].session.handshake_rtt_ms
        );

        let mut writer = Writer::new(Vec::new(), Format::PcapNg, link_type).unwrap();
        for frame in &frames[..4] {
            writer.write_frame(frame).unwrap();
        }
        let (events, _) = analyze(&writer.into_inner(), Limits::default());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].session.status, Status::Gap);
        assert!(events[0].session.server.is_some());
        assert!(events[0].session.client.is_none());
    }

    #[test]
    fn fragmented_fatal_alert_is_selected() {
        let capture = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples/captures/tls-fragmented-alert.pcap"),
        )
        .unwrap();
        let (events, summary) = analyze(&capture, Limits::default());
        assert_eq!(events.len(), 1);
        let session = &events[0].session;
        assert_eq!(session.status, Status::Alert);
        assert_eq!(session.alerts, [FATAL]);
        assert_eq!(summary.by_status.get(&Status::Alert), Some(&1));
        assert!(
            Selector {
                statuses: vec![Status::Alert],
                ..Default::default()
            }
            .matches(session)
        );
    }

    #[test]
    fn alert_framing_preserves_messages() {
        for bodies in [
            vec![vec![
                WARNING.level,
                WARNING.description,
                FATAL.level,
                FATAL.description,
            ]],
            vec![
                vec![WARNING.level],
                vec![WARNING.description, FATAL.level],
                vec![FATAL.description],
            ],
        ] {
            let wire: Vec<_> = bodies
                .iter()
                .flat_map(|body| record(CONTENT_TYPE_ALERT, body))
                .collect();
            for side in [Side::First, Side::Reverse] {
                for chunk_size in 1..=wire.len() {
                    let deliveries: Vec<_> =
                        wire.chunks(chunk_size).map(|bytes| (side, bytes)).collect();
                    let (events, _) = analyze(&capture(&deliveries), Limits::default());
                    assert_eq!(events.len(), 1);
                    assert_eq!(events[0].session.status, Status::Alert);
                    assert_eq!(events[0].session.alerts, [WARNING, FATAL]);
                    assert_eq!(events[0].session.alerts_dropped, 0);
                }
            }
        }
    }

    #[test]
    fn partial_alerts_remain_directional() {
        let level = record(CONTENT_TYPE_ALERT, &[FATAL.level]);
        let description = record(CONTENT_TYPE_ALERT, &[FATAL.description]);
        let warning = record(CONTENT_TYPE_ALERT, &[WARNING.level, WARNING.description]);
        let (events, _) = analyze(
            &capture(&[
                (Side::Reverse, &level),
                (Side::First, &warning),
                (Side::Reverse, &description),
            ]),
            Limits::default(),
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].session.status, Status::Alert);
        assert_eq!(events[0].session.alerts, [WARNING, FATAL]);
    }

    #[test]
    fn full_retention_preserves_fatal_alert() {
        let warning_count = MAX_ALERTS + 2;
        let body = [
            [WARNING.level, WARNING.description].repeat(warning_count),
            vec![FATAL.level, FATAL.description],
        ]
        .concat();
        let wire = record(CONTENT_TYPE_ALERT, &body);
        let (events, _) = analyze(&capture(&[(Side::Reverse, &wire)]), Limits::default());
        assert_eq!(events.len(), 1);
        let session = &events[0].session;
        assert_eq!(session.status, Status::Alert);
        assert_eq!(
            session.alerts,
            [vec![WARNING; MAX_ALERTS - 1], vec![FATAL]].concat()
        );
        assert_eq!(
            usize::try_from(session.alerts_dropped).unwrap() + session.alerts.len(),
            warning_count + 1
        );
    }

    #[test]
    fn partial_alerts_count_toward_limit() {
        let warning_bytes = [WARNING.level, WARNING.description].repeat(MAX_ALERTS);
        let warnings = record(CONTENT_TYPE_ALERT, &warning_bytes);
        let level = record(CONTENT_TYPE_ALERT, &[FATAL.level]);
        let description = record(CONTENT_TYPE_ALERT, &[FATAL.description]);
        let alert_budget = warning_bytes.len() + level.len();
        let pad_total = MAX_DIRECTION_BUFFER - alert_budget;
        let pad_first = pad_total / 2;
        let pad_reverse = pad_total - pad_first;
        let incomplete_handshake = |msg_type: u8, bytes: usize| -> Vec<Vec<u8>> {
            let declared_len = u32::try_from(bytes).unwrap();
            let mut payload = Vec::with_capacity(bytes);
            payload.push(msg_type);
            payload.extend_from_slice(&declared_len.to_be_bytes()[1..]);
            payload.resize(bytes, 0);
            payload
                .chunks(16_384)
                .map(|chunk| record(CONTENT_TYPE_HANDSHAKE, chunk))
                .collect()
        };
        let first_pad = incomplete_handshake(1, pad_first);
        let reverse_pad = incomplete_handshake(2, pad_reverse);
        let mut deliveries: Vec<(Side, &[u8])> = first_pad
            .iter()
            .map(|chunk| (Side::First, chunk.as_slice()))
            .chain(
                reverse_pad
                    .iter()
                    .map(|chunk| (Side::Reverse, chunk.as_slice())),
            )
            .collect();
        deliveries.extend([
            (Side::Reverse, warnings.as_slice()),
            (Side::Reverse, level.as_slice()),
            (Side::Reverse, description.as_slice()),
        ]);
        let bytes = capture(&deliveries);
        for (extra, status) in [(0, Status::Gap), (1, Status::Alert)] {
            let (events, summary) = analyze(
                &bytes,
                Limits {
                    max_buffered_bytes: MAX_DIRECTION_BUFFER + extra,
                    ..Default::default()
                },
            );
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].session.status, status);
            assert_eq!(summary.evicted_sessions, u64::from(extra == 0));
        }
    }
}
