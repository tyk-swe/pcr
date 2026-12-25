// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Follows one selected conversation through a pipeline run, emitting its
//! payload as [`Chunk`]s: the reassembler's in-order deliveries per
//! direction for TCP, one chunk per datagram for UDP. Its [`Summary`] also
//! counts captured bytes that were buffered but never deliverable.

use bytes::Bytes;

use crate::analysis::adapter::transport_payload;
use crate::analysis::pipeline::{FrameRecord, Summary as RunSummary};
use crate::analysis::reassembly::tcp::Event as TcpEvent;
use crate::analysis::session::{self, CollectorNeeds};
use crate::analysis::{FlowKey, ScopedFlowKey};
use crate::analysis::{StreamRef, StreamTransport};
use crate::error::BoundaryError;

/// Sender relative to the first captured frame, whose sender is the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum PeerDirection {
    #[serde(rename = "client")]
    ClientToServer,
    #[serde(rename = "server")]
    ServerToClient,
}

/// One run of conversation payload, in delivery order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub direction: PeerDirection,
    /// Run-local reassembly generation within this direction, starting at zero.
    pub direction_generation: u64,
    /// Frame whose arrival delivered these bytes. An out-of-order segment
    /// is delivered by the later frame that filled the hole before it.
    pub number: u64,
    pub bytes: Bytes,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub clock: crate::analysis::ClockReport,
    pub client_flow: Option<FlowKey>,
    pub scope: Option<crate::analysis::scope::Definition>,
    pub frames: u64,
    pub client_bytes: u64,
    pub server_bytes: u64,
    pub undelivered_bytes: u64,
}

#[derive(Debug)]
pub struct Collector {
    selector: StreamRef,
    summary: Summary,
    client_flow: Option<ScopedFlowKey>,
}

impl Collector {
    pub fn new(selector: StreamRef) -> Self {
        Self {
            selector,
            summary: Summary::default(),
            client_flow: None,
        }
    }

    pub fn observe(&mut self, record: &FrameRecord<'_>) -> Vec<Chunk> {
        match self.selector.transport {
            StreamTransport::Tcp => self.observe_tcp(record),
            StreamTransport::Udp => self.observe_udp(record),
        }
    }

    pub fn finish(self, summary: &RunSummary) -> Summary {
        self.finalize(summary, || Ok(()), |_| Ok(()))
            .expect("uncontrolled collection cannot fail")
    }

    fn finalize(
        mut self,
        summary: &RunSummary,
        mut check: impl FnMut() -> Result<(), BoundaryError>,
        mut emit: impl FnMut(Chunk) -> Result<(), BoundaryError>,
    ) -> Result<Summary, BoundaryError> {
        check()?;
        self.summary.clock = summary.clock.clone();
        if let Some(client) = self.client_flow.clone() {
            for event in &summary.trailing_tcp_events {
                check()?;
                match &event.event {
                    TcpEvent::Data {
                        flow: sender,
                        bytes,
                        ..
                    } => {
                        let Some(direction) = direction_of(sender, &client) else {
                            continue;
                        };
                        if bytes.is_empty() {
                            continue;
                        }
                        self.tally(direction, bytes.len());
                        emit(Chunk {
                            direction,
                            direction_generation: event.direction_generation,
                            number: event.delivery_frame.unwrap_or(summary.frames_read),
                            bytes: bytes.clone(),
                        })?;
                    }
                    TcpEvent::Evicted {
                        flow,
                        pending_bytes,
                        ..
                    } if direction_of(flow, &client).is_some() => {
                        self.add_undelivered(*pending_bytes);
                    }
                    _ => {}
                }
            }
        }
        check()?;
        Ok(self.summary)
    }

    fn observe_tcp(&mut self, record: &FrameRecord<'_>) -> Vec<Chunk> {
        if let Some(conversation) = record
            .tcp
            .and_then(|view| view.conversation)
            .filter(|stream| stream.index == self.selector.index)
        {
            self.claim_client(record, conversation.flow);
            self.summary.frames = self.summary.frames.saturating_add(1);
        }
        let Some(client) = self.client_flow.clone() else {
            return Vec::new();
        };
        let mut chunks = Vec::new();
        // Route both evictions and delayed decrypted plaintext by each event's own
        // stream identity: expiry or late DSB keylog updates can fire on another frame.
        for event in record.tcp_events {
            match &event.event {
                TcpEvent::Evicted {
                    flow,
                    pending_bytes,
                    ..
                } if direction_of(flow, &client).is_some() => {
                    self.add_undelivered(*pending_bytes);
                }
                TcpEvent::Data {
                    flow: sender,
                    bytes,
                    ..
                } if event.stream == self.selector.index => {
                    let Some(direction) = direction_of(sender, &client) else {
                        continue;
                    };
                    if bytes.is_empty() {
                        continue;
                    }
                    self.tally(direction, bytes.len());
                    chunks.push(Chunk {
                        direction,
                        direction_generation: event.direction_generation,
                        number: event.delivery_frame.unwrap_or(record.number),
                        bytes: bytes.clone(),
                    });
                }
                _ => {}
            }
        }
        chunks
    }

    fn observe_udp(&mut self, record: &FrameRecord<'_>) -> Vec<Chunk> {
        let Some(view) = record.udp else {
            return Vec::new();
        };
        let Some(conversation) = view
            .conversation
            .filter(|stream| stream.index == self.selector.index)
        else {
            return Vec::new();
        };
        let flow = conversation.flow;
        let client = self.claim_client(record, flow);
        self.summary.frames = self.summary.frames.saturating_add(1);
        let direction = if *flow == client {
            PeerDirection::ClientToServer
        } else {
            PeerDirection::ServerToClient
        };
        let bytes = transport_payload(view.decoded, view.layer);
        self.tally(direction, bytes.len());
        vec![Chunk {
            direction,
            direction_generation: 0,
            number: record.number,
            bytes,
        }]
    }

    fn claim_client(&mut self, record: &FrameRecord<'_>, flow: &ScopedFlowKey) -> ScopedFlowKey {
        self.client_flow
            .get_or_insert_with(|| {
                self.summary.client_flow = Some(flow.flow.clone());
                self.summary.scope = record.scope_definition(flow.scope).cloned();
                flow.clone()
            })
            .clone()
    }

    fn add_undelivered(&mut self, pending_bytes: usize) {
        self.summary.undelivered_bytes = self
            .summary
            .undelivered_bytes
            .saturating_add(pending_bytes as u64);
    }

    fn tally(&mut self, direction: PeerDirection, length: usize) {
        let counter = match direction {
            PeerDirection::ClientToServer => &mut self.summary.client_bytes,
            PeerDirection::ServerToClient => &mut self.summary.server_bytes,
        };
        *counter = counter.saturating_add(length as u64);
    }
}

fn direction_of(flow: &ScopedFlowKey, client: &ScopedFlowKey) -> Option<PeerDirection> {
    if flow == client {
        Some(PeerDirection::ClientToServer)
    } else if *flow == client.reverse() {
        Some(PeerDirection::ServerToClient)
    } else {
        None
    }
}

impl session::Collector for Collector {
    type Event = Chunk;
    type Summary = Summary;

    fn needs(&self) -> CollectorNeeds {
        match self.selector.transport {
            StreamTransport::Tcp => CollectorNeeds {
                tcp_stream: true,
                tcp_events: true,
                ..CollectorNeeds::default()
            },
            StreamTransport::Udp => CollectorNeeds {
                udp_stream: true,
                ..CollectorNeeds::default()
            },
        }
    }

    fn observe(
        &mut self,
        record: &FrameRecord<'_>,
        _deadline: &crate::budget::Deadline,
    ) -> Result<Vec<Chunk>, BoundaryError> {
        Ok(Self::observe(self, record))
    }

    fn finish(
        self,
        run: &RunSummary,
        deadline: &crate::budget::Deadline,
        event_sink: &mut dyn FnMut(Chunk) -> Result<(), BoundaryError>,
    ) -> Result<Summary, BoundaryError> {
        self.finalize(
            run,
            || session::check(deadline),
            |chunk| {
                session::check(deadline)?;
                event_sink(chunk)
            },
        )
    }
}
