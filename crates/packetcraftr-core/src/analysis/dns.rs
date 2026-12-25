// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod transactions;

use super::{
    FrameRecord, ScopedFlowKey, StreamTransport, Summary as RunSummary, adapter,
    application::{self, Error, Limits, Retained, TcpStreamFilter},
    provenance::{Accumulator, SourceSet},
    scope::Definition,
    session::{self, CollectorNeeds},
};
use crate::{
    error::BoundaryError,
    protocol::{
        BuiltinProtocol,
        application::dns::{self, Dns},
        transport::Udp,
        typed_layer,
    },
    registry::Registry,
};
use bytes::Bytes;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
pub use transactions::{Latency, Transaction, TransactionStatus};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Complete,
    Malformed,
    Incomplete,
    Gap,
    Conflict,
    Reset,
    Evicted,
}
#[derive(Clone, Debug)]
pub struct Message {
    pub index: u64,
    pub transport: StreamTransport,
    pub stream: u64,
    pub generation: u64,
    pub flow: ScopedFlowKey,
    pub status: Status,
    /// Complete DNS wire or the captured part, excluding the TCP length prefix.
    pub wire: Bytes,
    pub declared_length: Option<u16>,
    pub framing_bytes: Bytes,
    pub dns: Option<Dns>,
    pub error: Option<dns::Error>,
    pub sources: SourceSet,
}
#[derive(Clone, Debug)]
pub enum Event {
    Issue(StreamIssue),
    Message(Box<Message>),
    /// Emitted at finalization, after all messages are available for capture-order correlation.
    Transaction(Transaction),
}
#[derive(Clone, Debug, Serialize)]
pub struct StreamIssue {
    pub number: u64,
    pub flow: ScopedFlowKey,
    pub stream: u64,
    pub status: Status,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    pub messages: u64,
    pub complete_messages: u64,
    pub transactions: u64,
    pub matched_transactions: u64,
    pub unanswered_transactions: u64,
    pub orphan_responses: u64,
    pub duplicate_responses: u64,
}

struct Direction {
    stream: u64,
    generation: u64,
    prefix: Vec<u8>,
    body: Vec<u8>,
    sources: Option<Accumulator>,
    disabled: bool,
}
impl Direction {
    fn new(stream: u64, generation: u64) -> Self {
        Self {
            stream,
            generation,
            prefix: Vec::new(),
            body: Vec::new(),
            sources: None,
            disabled: false,
        }
    }
    fn length(&self) -> Option<u16> {
        (self.prefix.len() == 2).then(|| u16::from_be_bytes([self.prefix[0], self.prefix[1]]))
    }
    fn used(&self) -> usize {
        self.prefix.len() + self.body.len()
    }
}
/// Feed it unfiltered records with TCP events and physical-source tracking
/// enabled.
pub struct Collector {
    limits: Limits,
    ports: Vec<u16>,
    registry: Arc<Registry>,
    seen_streams: BTreeSet<(StreamTransport, u64)>,
    tcp: TcpStreamFilter,
    directions: BTreeMap<ScopedFlowKey, Direction>,
    scopes: BTreeMap<u32, Definition>,
    buffered: usize,
    retained: Retained,
    transactions: transactions::Tracker,
    summary: Summary,
}
impl Collector {
    /// `registry` must be the one the pipeline dissects with, so mDNS is
    /// recognized exactly when packet dissection recognizes it.
    pub fn new(
        limits: Limits,
        ports: impl IntoIterator<Item = u16>,
        registry: Arc<Registry>,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let ports = application::normalize_ports(ports, "dns_ports")?;
        Ok(Self {
            limits,
            tcp: TcpStreamFilter::new(ports.clone(), limits),
            ports,
            registry,
            seen_streams: BTreeSet::new(),
            directions: BTreeMap::new(),
            scopes: BTreeMap::new(),
            buffered: 0,
            retained: Retained::new(limits),
            transactions: transactions::Tracker::new(),
            summary: Summary::default(),
        })
    }
    fn register_stream(&mut self, transport: StreamTransport, stream: u64) -> Result<(), Error> {
        if !self.seen_streams.contains(&(transport, stream)) {
            self.limits.check_streams(self.seen_streams.len())?;
        }
        self.seen_streams.insert((transport, stream));
        Ok(())
    }
    pub fn scopes(&self) -> impl Iterator<Item = &Definition> {
        self.scopes.values().chain(
            self.tcp
                .scopes()
                .filter(|scope| !self.scopes.contains_key(&scope.id.get())),
        )
    }
    pub fn observe(&mut self, record: &FrameRecord<'_>) -> Result<Vec<Event>, Error> {
        let mut events = Vec::new();
        if let Some(view) = record.udp
            && let Some(conversation) = view.conversation
        {
            let flow = conversation.flow;
            if self.ports.contains(&flow.flow.source_port)
                || self.ports.contains(&flow.flow.destination_port)
            {
                self.register_stream(StreamTransport::Udp, conversation.index)?;
                if let Some(scope) = record.scope_definition(flow.scope) {
                    self.scopes
                        .entry(scope.id.get())
                        .or_insert_with(|| scope.clone());
                }
                let (range, expected) =
                    adapter::udp_payload(view.decoded, view.layer).ok_or(Error::Sources {
                        number: record.number,
                    })?;
                let payload = &view.decoded.frame.bytes()[range];
                let status = if payload.len() == expected {
                    Status::Complete
                } else {
                    Status::Incomplete
                };
                // The emitted wire and every decoded name/rdata slice derived
                // from it must own their bytes; slicing the record would pin
                // the entire frame allocation behind a few DNS bytes.
                let (wire, dns) = if status == Status::Complete
                    && let Some(decoded) = view
                        .decoded
                        .packet
                        .layer(view.layer.saturating_add(1))
                        .filter(|layer| BuiltinProtocol::Dns.identifies(*layer))
                        .and_then(|layer| {
                            typed_layer::<Dns>(BuiltinProtocol::Dns.as_str(), layer).ok()
                        })
                    && decoded.wire().as_ref() == payload
                    && decoded.is_mdns()
                        == dns::is_mdns_datagram(
                            &self.registry,
                            &Udp {
                                source_port: flow.flow.source_port,
                                destination_port: flow.flow.destination_port,
                                ..Udp::default()
                            },
                            payload,
                        ) {
                    let detached = decoded.detach_wire();
                    let wire = detached.wire().clone();
                    (wire, Some(detached))
                } else {
                    (Bytes::copy_from_slice(payload), None)
                };
                let sources = record
                    .udp_sources()
                    .ok_or(Error::Sources {
                        number: record.number,
                    })?
                    .clone();
                self.emit(
                    Message {
                        index: 0,
                        transport: StreamTransport::Udp,
                        stream: conversation.index,
                        generation: 0,
                        flow: flow.clone(),
                        status,
                        wire,
                        declared_length: Some(u16::try_from(expected).unwrap_or(u16::MAX)),
                        framing_bytes: Bytes::new(),
                        dns,
                        error: None,
                        sources,
                    },
                    &mut events,
                )?;
            }
        }
        if let Some(conversation) = record.tcp.and_then(|view| view.conversation)
            && (self.ports.contains(&conversation.flow.flow.source_port)
                || self
                    .ports
                    .contains(&conversation.flow.flow.destination_port))
        {
            self.register_stream(StreamTransport::Tcp, conversation.index)?;
        }
        for event in self.tcp.observe(record)? {
            self.tcp_event(event, record.number, &mut events)?;
        }
        Ok(events)
    }

    fn finalize(
        mut self,
        run: &RunSummary,
        mut check: impl FnMut() -> Result<(), Error>,
        mut emit: impl FnMut(Vec<Event>) -> Result<(), Error>,
    ) -> Result<Summary, Error> {
        check()?;
        let trailing = self
            .tcp
            .trailing(&run.trailing_tcp_events, run.frames_read)?;
        application::drain_batches(trailing, &mut check, &mut emit, |event, events| {
            if let application::Event::Evicted { flow, .. } = event {
                self.stop(flow, Status::Incomplete, events)
            } else {
                self.tcp_event(event, run.frames_read, events)
            }
        })?;
        let directions = std::mem::take(&mut self.directions);
        application::drain_batches(
            directions,
            &mut check,
            &mut emit,
            |(flow, mut direction), events| {
                self.flush(&flow, &mut direction, Status::Incomplete, events)
            },
        )?;
        self.transactions.finish(&mut check, |transaction| {
            self.summary.transactions += 1;
            match transaction.status {
                TransactionStatus::Matched => self.summary.matched_transactions += 1,
                TransactionStatus::Unanswered => self.summary.unanswered_transactions += 1,
                TransactionStatus::OrphanResponse => self.summary.orphan_responses += 1,
                TransactionStatus::DuplicateResponse => self.summary.duplicate_responses += 1,
            }
            emit(vec![Event::Transaction(transaction)])
        })?;
        check()?;
        Ok(self.summary)
    }
    fn tcp_event(
        &mut self,
        event: application::Event,
        number: u64,
        events: &mut Vec<Event>,
    ) -> Result<(), Error> {
        let issue = match &event {
            application::Event::Gap { flow, stream, .. } => Some((flow, stream, Status::Gap)),
            application::Event::Conflict { flow, stream, .. } => {
                Some((flow, stream, Status::Conflict))
            }
            application::Event::Evicted { flow, stream, .. } => {
                Some((flow, stream, Status::Evicted))
            }
            application::Event::Closed {
                flow,
                stream,
                reset: true,
                ..
            } => Some((flow, stream, Status::Reset)),
            _ => None,
        };
        if let Some((flow, stream, status)) = issue {
            events.push(Event::Issue(StreamIssue {
                number,
                flow: flow.clone(),
                stream: *stream,
                status,
            }));
        }
        match event {
            application::Event::Data(data) => {
                let mut direction = self
                    .directions
                    .remove(&data.flow)
                    .unwrap_or_else(|| Direction::new(data.stream, data.generation));
                if direction.generation != data.generation {
                    self.flush(&data.flow, &mut direction, Status::Evicted, events)?;
                    direction = Direction::new(data.stream, data.generation);
                }
                let mut input = data.bytes.as_ref();
                while !direction.disabled && !input.is_empty() {
                    let needed = direction
                        .length()
                        .map_or(2 - direction.prefix.len(), |len| {
                            usize::from(len) - direction.body.len()
                        });
                    let take = needed.min(input.len());
                    self.limits
                        .check_buffer(self.buffered.saturating_add(take))?;
                    if let Some(sources) = direction.sources.as_mut() {
                        sources.insert(&data.sources)?;
                    } else {
                        direction.sources = Some(Accumulator::new(&data.sources)?);
                    }
                    self.limits.check_source_spans(
                        direction
                            .sources
                            .as_ref()
                            .expect("initialized sources")
                            .len(),
                    )?;
                    if direction.prefix.len() < 2 {
                        direction.prefix.extend_from_slice(&input[..take]);
                    } else {
                        direction.body.extend_from_slice(&input[..take]);
                    }
                    self.buffered += take;
                    input = &input[take..];
                    if direction
                        .length()
                        .is_some_and(|len| direction.body.len() == usize::from(len))
                    {
                        self.flush(&data.flow, &mut direction, Status::Complete, events)?;
                    }
                }
                self.directions.insert(data.flow, direction);
            }
            application::Event::Gap { flow, .. } => {
                self.stop(flow, Status::Gap, events)?;
            }
            application::Event::Conflict { flow, .. } => {
                self.stop(flow, Status::Conflict, events)?;
            }
            application::Event::Evicted { flow, .. } => {
                self.stop(flow, Status::Evicted, events)?;
            }
            application::Event::Closed { flow, reset, .. } => {
                self.stop(
                    flow.clone(),
                    if reset {
                        Status::Reset
                    } else {
                        Status::Incomplete
                    },
                    events,
                )?;
                if reset {
                    self.stop(flow.reverse(), Status::Reset, events)?;
                }
            }
        }
        Ok(())
    }
    fn stop(
        &mut self,
        flow: ScopedFlowKey,
        status: Status,
        events: &mut Vec<Event>,
    ) -> Result<(), Error> {
        if let Some(mut direction) = self.directions.remove(&flow) {
            self.flush(&flow, &mut direction, status, events)?;
            direction.disabled = true;
            self.directions.insert(flow, direction);
        }
        Ok(())
    }
    fn flush(
        &mut self,
        flow: &ScopedFlowKey,
        direction: &mut Direction,
        status: Status,
        events: &mut Vec<Event>,
    ) -> Result<(), Error> {
        let Some(sources) = direction.sources.take() else {
            return Ok(());
        };
        let declared_length = direction.length();
        self.buffered -= direction.used();
        let framing_bytes = Bytes::from(std::mem::take(&mut direction.prefix));
        let wire = Bytes::from(std::mem::take(&mut direction.body));
        self.emit(
            Message {
                index: 0,
                transport: StreamTransport::Tcp,
                stream: direction.stream,
                generation: direction.generation,
                flow: flow.clone(),
                status,
                wire,
                declared_length,
                framing_bytes,
                dns: None,
                error: None,
                sources: sources.freeze()?,
            },
            events,
        )
    }
    fn emit(&mut self, mut message: Message, events: &mut Vec<Event>) -> Result<(), Error> {
        self.limits.check_messages(self.summary.messages as usize)?;
        self.retained.charge(message.wire.len())?;
        self.summary.messages += 1;
        message.index = self.summary.messages;
        if message.status == Status::Complete {
            if message.dns.is_some() {
                self.summary.complete_messages += 1;
            } else {
                let udp = Udp {
                    source_port: message.flow.flow.source_port,
                    destination_port: message.flow.flow.destination_port,
                    ..Udp::default()
                };
                let mdns = message.transport == StreamTransport::Udp
                    && dns::is_mdns_datagram(&self.registry, &udp, &message.wire);
                match Dns::from_wire_with_mdns(message.wire.clone(), dns::Limits::default(), mdns) {
                    Ok(dns) => {
                        self.summary.complete_messages += 1;
                        message.dns = Some(dns);
                    }
                    Err(error) => {
                        message.error = Some(error);
                        message.status = Status::Malformed;
                    }
                }
            }
        }
        self.transactions.observe(&message, &mut self.retained)?;
        events.push(Event::Message(Box::new(message)));
        Ok(())
    }
}

session::application_collector!(udp_stream: true,);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis::{FramePipeline, Options as PipelineOptions},
        build::Builder,
        frame::{Frame, LinkType},
        layer::Raw,
        packet::Packet,
        protocol::{
            application::dns::{Name, Question, Record, RecordValue},
            builtin,
            link::Ethernet,
            network::Ipv4,
            transport::Udp,
        },
    };
    use std::net::Ipv4Addr;

    fn build_udp_frame(source_port: u16, destination_port: u16, payload: Vec<u8>) -> Bytes {
        let mut packet = Packet::default();
        packet.push(Ethernet::default());
        packet.push(Ipv4 {
            source: Ipv4Addr::new(192, 0, 2, 1),
            destination: Ipv4Addr::new(192, 0, 2, 2),
            ..Ipv4::default()
        });
        packet.push(Udp {
            source_port,
            destination_port,
            ..Udp::default()
        });
        packet.push(Raw::new(payload));
        let built = Builder::new(builtin::registry())
            .build(
                packet,
                Default::default(),
                crate::build::Options {
                    mode: crate::codec::Mode::Permissive,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut padded = built.bytes.to_vec();
        padded.resize(padded.len() + 512, 0);
        Bytes::from(padded)
    }

    fn sample_dns_wire() -> Vec<u8> {
        let mut dns = Dns::default();
        dns.id = 0x4242;
        dns.response = true;
        dns.questions = vec![Question {
            name: Name::from_labels([Bytes::from_static(b"example"), Bytes::from_static(b"com")])
                .unwrap(),
            query_type: 1,
            class: 1,
        }];
        dns.answers = vec![Record {
            owner: Name::from_labels([Bytes::from_static(b"example"), Bytes::from_static(b"com")])
                .unwrap(),
            class: 1,
            ttl: 60,
            value: RecordValue::A(Ipv4Addr::new(192, 0, 2, 9)),
        }];
        dns.to_wire().unwrap().to_vec()
    }

    fn collect_single(ports: &[u16], frame_bytes: Bytes) -> (Message, bool) {
        let registry = builtin::registry();
        let options = PipelineOptions {
            track_sources: true,
            ..PipelineOptions::default()
        };
        let mut pipeline = FramePipeline::new(registry.clone(), options).unwrap();
        let mut collector =
            Collector::new(Limits::default(), ports.iter().copied(), registry).unwrap();
        let frame = Frame::new(
            Some(std::time::UNIX_EPOCH),
            LinkType::ETHERNET,
            frame_bytes.clone(),
        )
        .unwrap();
        let mut events = Vec::new();
        pipeline
            .push(
                1,
                frame,
                |_| Ok(()),
                |record| {
                    events.extend(collector.observe(&record).unwrap());
                    Ok(())
                },
            )
            .unwrap();
        drop(pipeline);
        let unpinned = frame_bytes.try_into_mut().is_ok();
        let message = events
            .into_iter()
            .find_map(|event| match event {
                Event::Message(message) => Some(*message),
                _ => None,
            })
            .expect("expected a DNS message");
        (message, unpinned)
    }

    #[test]
    fn collector_reuses_decoded_udp_layer_without_pinning_frame_buffer() {
        let wire = sample_dns_wire();
        let frame_bytes = build_udp_frame(53, 40000, wire.clone());
        let (message, unpinned) = collect_single(&[53], frame_bytes);
        assert!(unpinned);
        assert_eq!(message.status, Status::Complete);
        assert_eq!(message.wire.as_ref(), wire.as_slice());
        let dns = message.dns.expect("decoded DNS layer");
        assert_eq!(dns.id, 0x4242);
        assert_eq!(dns.wire().as_ptr(), message.wire.as_ptr());
    }

    #[test]
    fn collector_falls_back_on_custom_port_and_malformed_payload() {
        let wire = sample_dns_wire();
        let custom_frame = build_udp_frame(5354, 40000, wire.clone());
        let (custom, unpinned) = collect_single(&[5354], custom_frame);
        assert!(unpinned);
        assert_eq!(custom.status, Status::Complete);
        assert_eq!(custom.dns.expect("custom port DNS").id, 0x4242);

        let malformed_frame = build_udp_frame(53, 40000, vec![0x00, 0x01, 0x02]);
        let (malformed, unpinned) = collect_single(&[53], malformed_frame);
        assert!(unpinned);
        assert_eq!(malformed.status, Status::Malformed);
        assert!(malformed.dns.is_none());
        assert!(malformed.error.is_some());
    }
}
