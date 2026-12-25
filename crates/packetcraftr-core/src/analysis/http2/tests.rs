// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only
use super::settings::{
    ENABLE_PUSH, HEADER_TABLE_SIZE, INITIAL_WINDOW_SIZE, MAX_CONCURRENT_STREAMS, MAX_FRAME_SIZE,
    MAX_HEADER_LIST_SIZE, WINDOW_MAX,
};
use super::*;
use crate::analysis::{
    FlowKey,
    provenance::{SourceFrame, Tracker},
    scope::Interner,
};
use crate::protocol::application::http2::CLIENT_PREFACE;
use bytes::Bytes;
use std::time::UNIX_EPOCH;

const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const PRIORITY: u8 = 0x2;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PUSH_PROMISE: u8 = 0x5;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;

const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const ACK: u8 = 0x1;

fn flow() -> ScopedFlowKey {
    ScopedFlowKey {
        scope: Interner::default().intern(None, vec![]).unwrap(),
        flow: FlowKey {
            source: "192.0.2.1".parse().unwrap(),
            source_port: 40000,
            destination: "198.51.100.2".parse().unwrap(),
            destination_port: 80,
        },
    }
}

fn frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).expect("24-bit frame length");
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&length.to_be_bytes()[1..]);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn settings(pairs: &[(u16, u32)]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(pairs.len() * 6);
    for (id, value) in pairs {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    frame(SETTINGS, 0, 0, &payload)
}

fn settings_ack() -> Vec<u8> {
    frame(SETTINGS, ACK, 0, &[])
}

fn literal(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, u8::try_from(name.len()).unwrap()];
    out.extend_from_slice(name);
    out.push(u8::try_from(value.len()).unwrap());
    out.extend_from_slice(value);
    out
}

fn authority(value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x01, u8::try_from(value.len()).unwrap()];
    out.extend_from_slice(value);
    out
}

fn request_headers() -> Vec<u8> {
    let mut block = vec![0x82, 0x84, 0x86];
    block.extend_from_slice(&authority(b"example.test"));
    block
}

fn response_headers() -> Vec<u8> {
    vec![0x88]
}

fn response_headers_with_content_length(value: &[u8]) -> Vec<u8> {
    let mut block = response_headers();
    block.extend_from_slice(&literal(b"content-length", value));
    block
}

fn trailer_headers() -> Vec<u8> {
    literal(b"x-checksum", b"ok")
}

fn push_promise(stream_id: u32, promised: u32) -> Vec<u8> {
    let mut payload = promised.to_be_bytes().to_vec();
    payload.extend_from_slice(&request_headers());
    frame(PUSH_PROMISE, END_HEADERS, stream_id, &payload)
}

fn window_update(stream_id: u32, increment: u32) -> Vec<u8> {
    frame(WINDOW_UPDATE, 0, stream_id, &increment.to_be_bytes())
}

fn goaway(last_stream_id: u32) -> Vec<u8> {
    let mut payload = last_stream_id.to_be_bytes().to_vec();
    payload.extend_from_slice(&[0; 4]);
    frame(GOAWAY, 0, 0, &payload)
}

fn upgrade_offer() -> &'static [u8] {
    b"GET / HTTP/1.1\r\n\
      Host: example.test\r\n\
      Connection: Upgrade, HTTP2-Settings\r\n\
      Upgrade: h2c\r\n\
      HTTP2-Settings: AAMAAABk\r\n\
      \r\n"
}

struct Rig {
    collector: Collector,
    tracker: Tracker,
    deadline: Option<crate::budget::Deadline>,
    events: Vec<Event>,
    number: u64,
    generation: u64,
}

fn rig() -> Rig {
    rig_with(Limits::default())
}

fn rig_with(limits: Limits) -> Rig {
    rig_bounded(application::Limits::default(), limits)
}

fn rig_bounded(app: application::Limits, limits: Limits) -> Rig {
    Rig {
        collector: Collector::new(app, [80], limits).unwrap(),
        tracker: Tracker::new(1 << 22, 32).unwrap(),
        deadline: None,
        events: Vec::new(),
        number: 0,
        generation: 0,
    }
}

impl Rig {
    fn send_on(&mut self, flow: ScopedFlowKey, bytes: &[u8], generation: u64) -> Result<(), Error> {
        self.send_stream(flow, 0, generation, bytes)
    }

    fn send_stream(
        &mut self,
        flow: ScopedFlowKey,
        stream: u64,
        generation: u64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        self.number += 1;
        let number = self.number;
        self.collector.dispatch(
            application::Event::Data(application::Delivery {
                flow,
                stream,
                generation,
                bytes: Bytes::copy_from_slice(bytes),
                sources: self
                    .tracker
                    .single(SourceFrame {
                        number,
                        timestamp: UNIX_EPOCH,
                    })
                    .unwrap(),
            }),
            number,
            self.deadline.as_ref(),
            &mut self.events,
        )
    }

    fn send(&mut self, bytes: &[u8]) -> &mut Self {
        self.send_on(flow(), bytes, self.generation).unwrap();
        self
    }

    fn recv(&mut self, bytes: &[u8]) -> &mut Self {
        self.send_on(flow().reverse(), bytes, self.generation)
            .unwrap();
        self
    }

    fn event(&mut self, event: application::Event) -> &mut Self {
        self.number += 1;
        self.collector
            .dispatch(event, self.number, self.deadline.as_ref(), &mut self.events)
            .unwrap();
        self
    }

    fn client_close(&mut self, reset: bool) -> &mut Self {
        self.event(application::Event::Closed {
            flow: flow(),
            stream: 0,
            generation: self.generation,
            reset,
        })
    }

    fn server_close(&mut self, reset: bool) -> &mut Self {
        self.event(application::Event::Closed {
            flow: flow().reverse(),
            stream: 0,
            generation: self.generation,
            reset,
        })
    }

    fn finish(self) -> (Vec<Event>, Summary) {
        let (tail, summary) = self.collector.finish(&RunSummary::default()).unwrap();
        let mut events = self.events;
        events.extend(tail);
        (events, summary)
    }
}

fn handshake(rig: &mut Rig) {
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    let mut server = settings(&[]);
    server.extend_from_slice(&settings_ack());
    rig.recv(&server);
    rig.send(&settings_ack());
}

fn get_exchange(rig: &mut Rig) {
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.recv(&frame(HEADERS, END_HEADERS, 1, &response_headers()));
    rig.recv(&frame(DATA, END_STREAM, 1, b"hello"));
}

fn digest(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .map(|event| match event {
            Event::Issue(issue) => format!(
                "issue {} {:?} {:?} {:?} stream={:?} {}",
                issue.code,
                issue.status,
                issue.certainty,
                issue.scope,
                issue.http2_stream_id,
                issue.detail
            ),
            Event::Message(message) => format!(
                "message {:?} stream={} {:?} body={} headers={:?} trailers={:?}",
                message.kind,
                message.http2_stream_id,
                message.status,
                message.body_bytes,
                names(&message.headers),
                names(&message.trailers),
            ),
            Event::Frame(frame) => format!(
                "frame type={} stream={}",
                frame.header.frame_type, frame.header.stream_id
            ),
            Event::Connection(connection) => format!(
                "connection {:?} {:?} streams={} frames={} issues={} pending_settings={} pending_pings={}",
                connection.startup,
                connection.status,
                connection.streams,
                connection.frames,
                connection.issues,
                connection.pending_settings,
                connection.pending_pings,
            ),
        })
        .collect()
}

fn names(headers: &[Header]) -> Vec<String> {
    headers
        .iter()
        .map(|header| String::from_utf8_lossy(&header.name).into_owned())
        .collect()
}

fn pin(events: &[Event], expected: &[&str]) {
    pin_lines(&digest(events), expected);
}

fn pin_lines(actual: &[String], expected: &[&str]) {
    if actual != expected {
        let rendered = actual
            .iter()
            .map(|line| format!("    {line:?},"))
            .collect::<Vec<_>>()
            .join("\n");
        panic!("digest mismatch; actual:\n{rendered}");
    }
}

#[test]
fn prior_knowledge_request_response() {
    let mut rig = rig();
    handshake(&mut rig);
    get_exchange(&mut rig);
    rig.client_close(false).server_close(false);
    let (events, summary) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=1 stream=1",
            "frame type=0 stream=1",
            "message Response stream=1 Complete body=5 headers=[\":status\"] trailers=[]",
            "connection PriorKnowledge Complete streams=1 frames=7 issues=0 pending_settings=0 pending_pings=0",
        ],
    );
    assert_eq!(summary.connections, 1);
    assert_eq!(summary.prior_knowledge_connections, 1);
    assert_eq!(summary.messages, 2);
    assert_eq!(summary.complete_messages, 2);
    assert_eq!(summary.issues, 0);
}

#[test]
fn split_deliveries_produce_the_same_events() {
    let mut c1 = CLIENT_PREFACE.to_vec();
    c1.extend_from_slice(&settings(&[]));
    let mut s1 = settings(&[]);
    s1.extend_from_slice(&settings_ack());
    let mut c2 = settings_ack();
    c2.extend_from_slice(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    let mut s2 = frame(HEADERS, END_HEADERS, 1, &response_headers());
    s2.extend_from_slice(&frame(DATA, END_STREAM, 1, b"hello"));
    let baseline = {
        let mut rig = rig();
        rig.send(&c1);
        rig.recv(&s1);
        rig.send(&c2);
        rig.recv(&s2);
        rig.client_close(false).server_close(false);
        let (events, _) = rig.finish();
        digest(&events)
    };
    for side in 0..4 {
        let (a, b, c, d) = (&c1, &s1, &c2, &s2);
        let wire = [a, b, c, d][side];
        for split in 1..wire.len() {
            let mut rig = rig();
            let mut parts: Vec<(bool, &[u8])> = Vec::new();
            for (index, piece) in [a, b, c, d].iter().enumerate() {
                if index == side {
                    parts.push((index % 2 == 1, &piece[..split]));
                    parts.push((index % 2 == 1, &piece[split..]));
                } else {
                    parts.push((index % 2 == 1, piece));
                }
            }
            for (server, bytes) in parts {
                if server {
                    rig.recv(bytes);
                } else {
                    rig.send(bytes);
                }
            }
            rig.client_close(false).server_close(false);
            let (events, _) = rig.finish();
            assert_eq!(digest(&events), baseline, "wire {side} split at {split}");
        }
    }
}

#[test]
fn h2c_upgrade() {
    let mut rig = rig();
    rig.send(upgrade_offer());
    rig.recv(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n");
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    let mut server = settings(&[]);
    server.extend_from_slice(&settings_ack());
    rig.recv(&server);
    rig.send(&settings_ack());
    rig.recv(&frame(HEADERS, END_HEADERS, 1, &response_headers()));
    rig.recv(&frame(DATA, END_STREAM, 1, b"world"));
    rig.client_close(false).server_close(false);
    let (events, summary) = rig.finish();
    pin(
        &events,
        &[
            "message Request stream=1 Complete body=0 headers=[\"Host\", \"Connection\", \"Upgrade\", \"HTTP2-Settings\"] trailers=[]",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "frame type=0 stream=1",
            "message Response stream=1 Complete body=5 headers=[\":status\"] trailers=[]",
            "connection H2c Complete streams=1 frames=6 issues=0 pending_settings=0 pending_pings=0",
        ],
    );
    assert_eq!(summary.upgraded_connections, 1);
}

#[test]
fn partial_h2c_body_preserves_sources() {
    let mut rig = rig();
    rig.send(b"POST / HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nContent-Length: 6\r\n\r\nabc");
    rig.send(b"def");
    rig.recv(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n");
    handshake(&mut rig);
    rig.recv(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &response_headers(),
    ));
    rig.client_close(false).server_close(false);
    let (events, summary) = rig.finish();
    let request = events
        .iter()
        .find_map(|event| match event {
            Event::Message(message) if message.kind == MessageKind::Request => Some(message),
            _ => None,
        })
        .unwrap();
    assert_eq!(request.status, Status::Complete);
    assert_eq!(request.body_bytes, 6);
    assert_eq!(numbers(Some(&request.sources)), [1, 2]);
    assert_eq!(summary.upgraded_connections, 1);
    assert_eq!(summary.issues, 0);
}

#[test]
fn refused_upgrade() {
    let mut rig = rig();
    rig.send(upgrade_offer());
    rig.recv(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "issue refused_upgrade Complete Confirmed Connection stream=None the server declined this h2c upgrade request",
            "issue settings_unobserved Incomplete Confirmed Connection stream=None the endpoint's initial SETTINGS were never observed",
            "issue settings_unobserved Incomplete Confirmed Connection stream=None the endpoint's initial SETTINGS were never observed",
            "connection Unknown Unsupported streams=0 frames=0 issues=3 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn incomplete_upgrade() {
    let mut rig = rig();
    rig.send(upgrade_offer());
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "issue settings_unobserved Incomplete Confirmed Connection stream=None the endpoint's initial SETTINGS were never observed",
            "issue capture_end Incomplete Confirmed Capture stream=None the capture ended before connection analysis completed",
            "issue incomplete_upgrade Incomplete Confirmed Capture stream=None the byte stream ended before the h2c upgrade completed",
            "connection Unknown Incomplete streams=0 frames=0 issues=3 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn tls_bytes_are_unsupported() {
    let mut rig = rig();
    rig.send(
        b"\x16\x03\x01\x00\x2e\x01\x00\x00\x2a\x03\x03\
          \x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\
          \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\
          \x00\x00\x02\x00\x2f\x01\x00",
    );
    let (events, summary) = rig.finish();
    pin(
        &events,
        &[
            "connection Unknown Unsupported streams=0 frames=0 issues=0 pending_settings=0 pending_pings=0",
        ],
    );
    assert_eq!(summary.unsupported_connections, 1);
}

#[test]
fn garbage_is_unsupported() {
    let mut rig = rig();
    rig.send(b"this is not http at all\n");
    let (events, summary) = rig.finish();
    pin(
        &events,
        &[
            "issue capture_end Incomplete Confirmed Capture stream=None the capture ended before connection analysis completed",
            "issue unconsumed_bytes Incomplete Confirmed Capture stream=None the byte stream ended with undecoded bytes",
            "connection Unknown Unsupported streams=0 frames=0 issues=2 pending_settings=0 pending_pings=0",
        ],
    );
    assert_eq!(summary.unsupported_connections, 1);
}

#[test]
fn bad_preface() {
    let mut rig = rig();
    rig.send(b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n");
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "issue bad_preface Malformed Confirmed Connection stream=None client connection preface does not match the HTTP/2 magic",
            "issue settings_unobserved Incomplete Confirmed Connection stream=None the endpoint's initial SETTINGS were never observed",
            "connection PriorKnowledge Malformed streams=0 frames=0 issues=2 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn frame_over_max_size() {
    let mut rig = rig();
    let mut wire = CLIENT_PREFACE.to_vec();
    wire.extend_from_slice(&settings(&[]));
    wire.extend_from_slice(&[0, 0x40, 0x01, HEADERS, END_HEADERS, 0, 0, 0, 1]);
    rig.send(&wire);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "issue frame_over_max_size Malformed Confirmed Connection stream=None frame payload 16385 exceeds the permitted maximum",
            "connection PriorKnowledge Malformed streams=0 frames=1 issues=1 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn frame_size_ordering() {
    let mut rig = rig();
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    rig.recv(&settings(&[(MAX_FRAME_SIZE, 32768)]));
    rig.send(&frame(0xf0, 0, 0, &vec![0; 20000]));
    rig.send(&settings_ack());
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "issue frame_size_ordering Malformed ObservedOrder Connection stream=None frame payload 20000 exceeds an unacknowledged bound",
            "frame type=240 stream=0",
            "frame type=4 stream=0",
            "connection PriorKnowledge Incomplete streams=0 frames=4 issues=1 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn stray_continuation() {
    let mut rig = rig();
    let mut wire = CLIENT_PREFACE.to_vec();
    wire.extend_from_slice(&settings(&[]));
    wire.extend_from_slice(&frame(CONTINUATION, END_HEADERS, 1, &[0x82]));
    rig.send(&wire);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "issue stray_continuation Malformed Confirmed Connection stream=Some(1) CONTINUATION does not follow a header block",
            "connection PriorKnowledge Malformed streams=0 frames=2 issues=1 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn broken_header_block_interruption() {
    let mut rig = rig();
    let mut wire = CLIENT_PREFACE.to_vec();
    wire.extend_from_slice(&settings(&[]));
    wire.extend_from_slice(&frame(HEADERS, 0, 1, &[0x82]));
    wire.extend_from_slice(&frame(DATA, 0, 1, b"x"));
    rig.send(&wire);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "issue broken_header_block Malformed Confirmed Connection stream=Some(1) a frame interrupts an unfinished header block",
            "issue truncated_header_block Malformed Confirmed Capture stream=Some(1) the connection failed inside a header block",
            "connection PriorKnowledge Malformed streams=0 frames=3 issues=2 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn broken_header_block_invalid_priority() {
    let mut rig = rig();
    let mut wire = CLIENT_PREFACE.to_vec();
    wire.extend_from_slice(&settings(&[]));
    wire.extend_from_slice(&frame(HEADERS, 0, 1, &[0x82]));
    wire.extend_from_slice(&frame(PRIORITY, 0, 1, &[0; 4]));
    rig.send(&wire);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "issue broken_header_block Malformed Confirmed Connection stream=None an invalid PRIORITY frame interrupts an unfinished header block",
            "issue truncated_header_block Malformed Confirmed Capture stream=Some(1) the connection failed inside a header block",
            "connection PriorKnowledge Malformed streams=0 frames=2 issues=2 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn missing_initial_settings() {
    let mut rig = rig();
    let mut wire = CLIENT_PREFACE.to_vec();
    wire.extend_from_slice(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.send(&wire);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=1 stream=1",
            "issue missing_initial_settings Malformed Confirmed Connection stream=None the first frame on a direction was not a non-ACK SETTINGS",
            "issue settings_unobserved Incomplete Confirmed Connection stream=None the endpoint's initial SETTINGS were never observed",
            "connection PriorKnowledge Malformed streams=0 frames=1 issues=2 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn priority_self_dependency() {
    let mut rig = rig();
    handshake(&mut rig);
    let mut payload = 3u32.to_be_bytes().to_vec();
    payload.push(15);
    rig.send(&frame(PRIORITY, 0, 3, &payload));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "issue frame_invalid Malformed Confirmed Stream stream=Some(3) priority depends on its own stream",
            "connection PriorKnowledge Malformed streams=1 frames=5 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn zero_window_update() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&window_update(0, 0));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "issue frame_invalid Malformed Confirmed Connection stream=None WINDOW_UPDATE has a zero increment",
            "connection PriorKnowledge Malformed streams=0 frames=5 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn continuation_chain_completes_a_message() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(HEADERS, END_STREAM, 1, &[0x82, 0x84]));
    let mut rest = vec![0x86];
    rest.extend_from_slice(&authority(b"example.test"));
    rig.send(&frame(CONTINUATION, END_HEADERS, 1, &rest));
    rig.recv(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &response_headers(),
    ));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "frame type=9 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=1 stream=1",
            "message Response stream=1 Complete body=0 headers=[\":status\"] trailers=[]",
            "connection PriorKnowledge Complete streams=1 frames=7 issues=0 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn unpromised_stream() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        2,
        &request_headers(),
    ));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=2",
            "issue unpromised_stream Malformed Confirmed Connection stream=Some(2) HEADERS opened a stream the endpoint did not initiate",
            "connection PriorKnowledge Malformed streams=0 frames=5 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn headers_on_lower_reused_id() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        3,
        &request_headers(),
    ));
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=3",
            "message Request stream=3 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=1 stream=1",
            "issue closed_stream_headers Malformed Confirmed Stream stream=Some(1) HEADERS arrived on a fully closed stream",
            "connection PriorKnowledge Malformed streams=1 frames=6 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn reset_idle_stream_confirmed() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(RST_STREAM, 0, 1, &[0; 4]));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=3 stream=1",
            "issue reset_idle_stream Malformed Confirmed Connection stream=Some(1) RST_STREAM on a stream that was never opened",
            "connection PriorKnowledge Malformed streams=0 frames=5 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn reset_idle_stream_indeterminate() {
    let mut rig = rig();
    rig.recv(&settings(&[]));
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    rig.recv(&frame(RST_STREAM, 0, 1, &[0; 4]));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=3 stream=1",
            "issue reset_idle_stream Incomplete Indeterminate Connection stream=Some(1) RST_STREAM on a stream that was never opened",
            "connection PriorKnowledge Incomplete streams=1 frames=3 issues=1 pending_settings=2 pending_pings=0",
        ],
    );
}

#[test]
fn active_streams() {
    let mut rig = rig_with(Limits {
        max_active_streams: 1,
        ..Limits::default()
    });
    handshake(&mut rig);
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    rig.send(&frame(HEADERS, END_HEADERS, 3, &request_headers()));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "frame type=1 stream=3",
            "issue active_streams Limit Confirmed Connection stream=Some(3) concurrent streams exceed the configured bound",
            "message Request stream=1 Limit body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "connection PriorKnowledge Limit streams=1 frames=6 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn concurrent_streams() {
    let mut rig = rig();
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    let mut server = settings(&[(MAX_CONCURRENT_STREAMS, 0)]);
    server.extend_from_slice(&settings_ack());
    rig.recv(&server);
    rig.send(&settings_ack());
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "issue concurrent_streams Malformed Confirmed Stream stream=Some(1) open streams exceed the peer's acknowledged limit",
            "connection PriorKnowledge Malformed streams=1 frames=5 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn headers_after_end() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=1 stream=1",
            "issue headers_after_end Malformed Confirmed Stream stream=Some(1) HEADERS arrived after the sender already ended the stream",
            "connection PriorKnowledge Malformed streams=1 frames=6 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn content_length_mismatch() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.recv(&frame(
        HEADERS,
        END_HEADERS,
        1,
        &response_headers_with_content_length(b"5"),
    ));
    rig.recv(&frame(DATA, END_STREAM, 1, b"abc"));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=1 stream=1",
            "frame type=0 stream=1",
            "issue content_length_mismatch Malformed Confirmed Stream stream=Some(1) observed body length does not match content-length",
            "message Response stream=1 Malformed body=3 headers=[\":status\", \"content-length\"] trailers=[]",
            "connection PriorKnowledge Malformed streams=1 frames=7 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn trailers() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    let head_number = rig.number;
    rig.send(&frame(DATA, 0, 1, b"hi"));
    let data_number = rig.number;
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &trailer_headers(),
    ));
    let trailer_number = rig.number;
    rig.recv(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &response_headers(),
    ));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    let request = events
        .iter()
        .find_map(|event| match event {
            Event::Message(message) if message.kind == MessageKind::Request => Some(message),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        request.header_blocks,
        [
            Bytes::from(request_headers()),
            Bytes::from(trailer_headers())
        ]
    );
    assert_eq!(
        numbers(Some(&request.sources)),
        [head_number, data_number, trailer_number]
    );
    assert_eq!(
        numbers(request.compression_sources.as_ref()),
        [head_number, trailer_number]
    );
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "frame type=0 stream=1",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=2 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[\"x-checksum\"]",
            "frame type=1 stream=1",
            "message Response stream=1 Complete body=0 headers=[\":status\"] trailers=[]",
            "connection PriorKnowledge Complete streams=1 frames=8 issues=0 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn trailer_without_end_stream() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    rig.send(&frame(HEADERS, END_HEADERS, 1, &trailer_headers()));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "frame type=1 stream=1",
            "issue trailer_without_end_stream Malformed Confirmed Stream stream=Some(1) a trailer block must terminate the stream",
            "message Request stream=1 Malformed body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[\"x-checksum\"]",
            "connection PriorKnowledge Malformed streams=1 frames=6 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn data_without_headers() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.recv(&frame(DATA, 0, 1, b"xyz"));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=0 stream=1",
            "issue data_without_headers Malformed Confirmed Stream stream=Some(1) DATA arrived before a header block on the stream",
            "connection PriorKnowledge Malformed streams=1 frames=6 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn data_closed_stream() {
    let mut rig = rig();
    handshake(&mut rig);
    get_exchange(&mut rig);
    rig.recv(&frame(DATA, 0, 1, b"x"));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=1 stream=1",
            "frame type=0 stream=1",
            "message Response stream=1 Complete body=5 headers=[\":status\"] trailers=[]",
            "frame type=0 stream=1",
            "issue data_closed_stream Malformed Confirmed Stream stream=Some(1) DATA arrived on a fully closed stream",
            "connection PriorKnowledge Malformed streams=1 frames=8 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn unsolicited_settings_ack() {
    let mut rig = rig();
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    rig.server_close(false);
    rig.send(&settings_ack());
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "issue unsolicited_settings_ack Malformed Confirmed Connection stream=None a SETTINGS acknowledgment does not match a pending SETTINGS",
            "issue settings_unobserved Incomplete Confirmed Connection stream=None the endpoint's initial SETTINGS were never observed",
            "connection PriorKnowledge Malformed streams=0 frames=2 issues=2 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn invalid_settings_values() {
    for (server_side, pairs, code, detail) in [
        (
            false,
            &[(ENABLE_PUSH, 2)][..],
            "settings_enable_push_value",
            "SETTINGS_ENABLE_PUSH value is not 0 or 1",
        ),
        (
            true,
            &[(ENABLE_PUSH, 1)][..],
            "settings_enable_push_role",
            "a server must not send SETTINGS_ENABLE_PUSH",
        ),
        (
            false,
            &[(INITIAL_WINDOW_SIZE, 0x8000_0000)][..],
            "settings_initial_window_size",
            "SETTINGS_INITIAL_WINDOW_SIZE exceeds 2^31-1",
        ),
        (
            false,
            &[(MAX_FRAME_SIZE, 100)][..],
            "settings_max_frame_size",
            "SETTINGS_MAX_FRAME_SIZE is outside 16384..=16777215",
        ),
    ] {
        let mut rig = rig();
        let mut preface = CLIENT_PREFACE.to_vec();
        preface.extend_from_slice(&settings(&[]));
        rig.send(&preface);
        if server_side {
            rig.recv(&settings(pairs));
        } else {
            rig.send(&settings(pairs));
        }
        let (events, _) = rig.finish();
        let issue_line =
            format!("issue {code} Malformed Confirmed Connection stream=None {detail}");
        pin(
            &events,
            &[
                "frame type=4 stream=0",
                "frame type=4 stream=0",
                issue_line.as_str(),
                "connection PriorKnowledge Malformed streams=0 frames=2 issues=1 pending_settings=2 pending_pings=0",
            ],
        );
    }
}

#[test]
fn unacknowledged_settings_stay_pending() {
    let mut rig = rig();
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    rig.recv(&settings(&[]));
    rig.send(&settings_ack());
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "connection PriorKnowledge Complete streams=0 frames=3 issues=0 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn pending_settings_limit() {
    let mut rig = rig_with(Limits {
        max_pending_settings: 1,
        ..Limits::default()
    });
    let mut wire = CLIENT_PREFACE.to_vec();
    wire.extend_from_slice(&settings(&[]));
    wire.extend_from_slice(&settings(&[]));
    rig.send(&wire);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "issue pending_settings Limit Confirmed Connection stream=None unacknowledged SETTINGS frames exceed the configured bound",
            "connection PriorKnowledge Limit streams=0 frames=2 issues=1 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn unmatched_ping_ack() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(PING, 0, 0, b"12345678"));
    rig.recv(&frame(PING, ACK, 0, b"87654321"));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=6 stream=0",
            "frame type=6 stream=0",
            "issue unmatched_ping_ack Incomplete ObservedOrder Connection stream=None a PING acknowledgment carries an opaque value never observed",
            "connection PriorKnowledge Incomplete streams=0 frames=6 issues=1 pending_settings=0 pending_pings=1",
        ],
    );
}

#[test]
fn goaway_last_stream_increased() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.recv(&goaway(3));
    rig.recv(&goaway(5));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=7 stream=0",
            "frame type=7 stream=0",
            "issue goaway_last_stream_increased Malformed Confirmed Connection stream=None GOAWAY last_stream_id must not increase",
            "connection PriorKnowledge Malformed streams=0 frames=6 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn goaway_unprocessed() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.recv(&goaway(0));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=7 stream=0",
            "issue goaway_unprocessed Unprocessed Confirmed Stream stream=Some(1) GOAWAY excludes this already-emitted request; the earlier event records byte completeness only",
            "connection PriorKnowledge Unprocessed streams=1 frames=6 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn connection_window_exceeded() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.recv(&window_update(1, 1_048_576));
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    let payload = vec![b'x'; 16384];
    for _ in 0..4 {
        rig.send(&frame(DATA, 0, 1, &payload));
    }
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=8 stream=1",
            "issue window_update_unknown_stream Malformed ObservedOrder Connection stream=Some(1) WINDOW_UPDATE on a stream that is not open",
            "frame type=1 stream=1",
            "frame type=0 stream=1",
            "frame type=0 stream=1",
            "frame type=0 stream=1",
            "frame type=0 stream=1",
            "issue connection_window_exceeded Malformed ObservedOrder Connection stream=Some(1) DATA exceeded the observed connection window",
            "issue stream_window_exceeded Malformed ObservedOrder Stream stream=Some(1) DATA exceeded the observed stream window",
            "message Request stream=1 Incomplete body=65536 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "issue connection_window_exceeded Malformed Confirmed Connection stream=Some(0) DATA exhausted connection credit after the granting direction ended; prior DATA evidence is retained",
            "connection PriorKnowledge Malformed streams=1 frames=10 issues=4 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn stream_window_exceeded() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.recv(&window_update(0, 1_048_576));
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    let payload = vec![b'x'; 16384];
    for _ in 0..4 {
        rig.send(&frame(DATA, 0, 1, &payload));
    }
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=8 stream=0",
            "frame type=1 stream=1",
            "frame type=0 stream=1",
            "frame type=0 stream=1",
            "frame type=0 stream=1",
            "frame type=0 stream=1",
            "issue stream_window_exceeded Malformed ObservedOrder Stream stream=Some(1) DATA exceeded the observed stream window",
            "message Request stream=1 Incomplete body=65536 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "issue stream_window_exceeded Malformed Confirmed Stream stream=Some(1) DATA exhausted stream credit after the granting direction ended; prior DATA evidence is retained",
            "connection PriorKnowledge Malformed streams=1 frames=10 issues=2 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn connection_window_overflow() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.recv(&window_update(0, 0x7fff_ffff));
    rig.client_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=8 stream=0",
            "issue connection_window_overflow Incomplete ObservedOrder Connection stream=Some(0) connection flow window exceeds 2^31-1",
            "issue connection_window_overflow Malformed Confirmed Connection stream=Some(0) connection flow window remains above 2^31-1 after sender FIN; earlier WINDOW_UPDATE evidence is retained",
            "connection PriorKnowledge Malformed streams=0 frames=5 issues=2 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn stream_window_overflow() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.recv(&window_update(1, 0x7fff_ffff));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=8 stream=1",
            "issue stream_window_overflow Malformed Confirmed Stream stream=Some(1) stream flow window exceeds 2^31-1",
            "connection PriorKnowledge Malformed streams=1 frames=6 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn push_promises_preserve_headers_and_sources() {
    for (index, method, status) in [
        (0x82, b"GET".as_slice(), Status::Complete),
        (0x83, b"POST".as_slice(), Status::Malformed),
    ] {
        let mut rig = rig();
        handshake(&mut rig);
        rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
        let block = [vec![index], request_headers()[1..].to_vec()].concat();
        let payload = [2_u32.to_be_bytes().as_slice(), block.as_slice()].concat();
        let wire = frame(PUSH_PROMISE, END_HEADERS, 1, &payload);
        let split = wire.len() / 2;
        rig.recv(&wire[..split]);
        let first_number = rig.number;
        rig.recv(&wire[split..]);
        let last_number = rig.number;
        let (events, _) = rig.finish();
        let promise = events
            .iter()
            .find_map(|event| match event {
                Event::Message(message) if message.kind == MessageKind::PushPromise => {
                    Some(message)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(promise.status, status);
        assert_eq!(promise.header_blocks, [Bytes::from(block)]);
        assert_eq!(
            promise
                .headers
                .iter()
                .find(|header| header.name.as_ref() == b":method")
                .map(|header| header.value.as_ref()),
            Some(method)
        );
        assert_eq!(numbers(Some(&promise.sources)), [first_number, last_number]);
        assert_eq!(
            numbers(promise.compression_sources.as_ref()),
            [first_number, last_number]
        );
    }
}

#[test]
fn push_disabled() {
    let mut rig = rig();
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[(ENABLE_PUSH, 0)]));
    rig.send(&preface);
    let mut server = settings(&[]);
    server.extend_from_slice(&settings_ack());
    rig.recv(&server);
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    rig.recv(&push_promise(1, 2));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "frame type=5 stream=1",
            "issue push_disabled Malformed Confirmed Connection stream=Some(1) PUSH_PROMISE while the client has push disabled",
            "message Request stream=1 Malformed body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "connection PriorKnowledge Malformed streams=1 frames=5 issues=1 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn client_push_promise() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&push_promise(1, 2));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=5 stream=1",
            "issue client_push_promise Malformed Confirmed Connection stream=Some(1) a client sent PUSH_PROMISE",
            "connection PriorKnowledge Malformed streams=0 frames=5 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn promised_stream_id() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    rig.recv(&push_promise(1, 1));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "frame type=5 stream=1",
            "issue promised_stream_id Malformed Confirmed Connection stream=Some(1) PUSH_PROMISE names a reused or client-numbered stream",
            "message Request stream=1 Malformed body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "connection PriorKnowledge Malformed streams=1 frames=6 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn push_promise_closed_parent() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.recv(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &response_headers(),
    ));
    rig.recv(&push_promise(1, 2));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "frame type=1 stream=1",
            "message Response stream=1 Complete body=0 headers=[\":status\"] trailers=[]",
            "frame type=5 stream=1",
            "issue push_promise_closed_parent Malformed Confirmed Connection stream=Some(1) PUSH_PROMISE on a parent stream that cannot push",
            "connection PriorKnowledge Malformed streams=1 frames=7 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn tcp_faults_mid_frame() {
    for (event, code, status, detail) in [
        (
            application::Event::Gap {
                flow: flow(),
                stream: 0,
                generation: 0,
            },
            "tcp_gap",
            "Gap",
            "a TCP sequence gap invalidated the byte stream",
        ),
        (
            application::Event::Conflict {
                flow: flow(),
                stream: 0,
                generation: 0,
            },
            "tcp_conflict",
            "Conflict",
            "conflicting TCP retransmissions invalidated the byte stream",
        ),
        (
            application::Event::Evicted {
                flow: flow(),
                stream: 0,
                generation: 0,
            },
            "tcp_evicted",
            "Evicted",
            "reassembly state was evicted before the stream completed",
        ),
    ] {
        let mut rig = rig();
        let mut wire = CLIENT_PREFACE.to_vec();
        wire.extend_from_slice(&settings(&[]));
        wire.extend_from_slice(&frame(HEADERS, END_HEADERS, 1, &request_headers())[..5]);
        rig.send(&wire);
        rig.event(event);
        let (events, _) = rig.finish();
        let fault = format!("issue {code} {status} Confirmed Capture stream=None {detail}");
        let unconsumed_issue = events
            .iter()
            .find_map(|event| match event {
                Event::Issue(issue) if issue.code == IssueCode::UnconsumedBytes => Some(issue),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            unconsumed_issue.wire.as_ref(),
            &frame(HEADERS, END_HEADERS, 1, &request_headers())[..5]
        );
        assert_eq!(numbers(unconsumed_issue.sources.as_ref()), [1]);
        let unconsumed = format!(
            "issue unconsumed_bytes {status} Confirmed Capture stream=None the byte stream ended with undecoded bytes"
        );
        let connection = format!(
            "connection PriorKnowledge {status} streams=0 frames=1 issues=2 pending_settings=1 pending_pings=0"
        );
        pin(
            &events,
            &[
                "frame type=4 stream=0",
                fault.as_str(),
                unconsumed.as_str(),
                connection.as_str(),
            ],
        );
    }
}

#[test]
fn connection_reset() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.client_close(true);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "message Request stream=1 Complete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "issue connection_reset Reset Confirmed Capture stream=None the TCP connection reset",
            "connection PriorKnowledge Reset streams=1 frames=5 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn generation_replaced() {
    let mut rig = rig();
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    rig.send_on(flow(), &preface, 1).unwrap();
    let mut server = settings(&[]);
    server.extend_from_slice(&settings_ack());
    rig.recv(&server);
    rig.send(&settings_ack());
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "issue generation_replaced Evicted Confirmed Capture stream=None the TCP tuple was reused for a newer connection",
            "connection PriorKnowledge Evicted streams=0 frames=1 issues=1 pending_settings=1 pending_pings=0",
            "frame type=4 stream=0",
            "issue generation_replaced Evicted Confirmed Capture stream=None the TCP tuple was reused for a newer connection",
            "connection PriorKnowledge Evicted streams=0 frames=1 issues=1 pending_settings=1 pending_pings=0",
            "issue truncated_stream Incomplete Confirmed Capture stream=None connection closed before startup was determined",
            "issue truncated_stream Incomplete Confirmed Capture stream=None connection closed before startup was determined",
            "issue capture_end Incomplete Confirmed Capture stream=None the capture ended before connection analysis completed",
            "connection Unknown Incomplete streams=0 frames=0 issues=3 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn fin_mid_frame() {
    let mut rig = rig();
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    rig.recv(&settings(&[]));
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers())[..5]);
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "issue truncated_stream Incomplete Confirmed Capture stream=None connection closed mid-frame",
            "connection PriorKnowledge Incomplete streams=0 frames=2 issues=1 pending_settings=2 pending_pings=0",
        ],
    );
}

#[test]
fn capture_end_open_stream() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=1 stream=1",
            "issue capture_end Incomplete Confirmed Capture stream=None the capture ended before connection analysis completed",
            "message Request stream=1 Incomplete body=0 headers=[\":method\", \":path\", \":scheme\", \":authority\"] trailers=[]",
            "connection PriorKnowledge Incomplete streams=1 frames=5 issues=1 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn settings_unobserved() {
    let mut rig = rig();
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface);
    rig.server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "issue settings_unobserved Incomplete Confirmed Connection stream=None the endpoint's initial SETTINGS were never observed",
            "issue capture_end Incomplete Confirmed Capture stream=None the capture ended before connection analysis completed",
            "connection PriorKnowledge Incomplete streams=0 frames=1 issues=2 pending_settings=1 pending_pings=0",
        ],
    );
}

#[test]
fn max_frames_limit() {
    let mut rig = rig_with(Limits {
        max_frames: 2,
        ..Limits::default()
    });
    let mut wire = CLIENT_PREFACE.to_vec();
    wire.extend_from_slice(&settings(&[]));
    wire.extend_from_slice(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    wire.extend_from_slice(&frame(DATA, 0, 1, b"x"));
    let error = rig.send_on(flow(), &wire, 0).unwrap_err();
    assert!(
        matches!(
            error,
            Error::Application(application::Error::Limit {
                field: "max_frames",
                ..
            })
        ),
        "{error:?}"
    );
}

#[test]
fn max_streams_limit() {
    let mut rig = rig_with(Limits {
        max_streams: 1,
        ..Limits::default()
    });
    let mut wire = CLIENT_PREFACE.to_vec();
    wire.extend_from_slice(&settings(&[]));
    wire.extend_from_slice(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    wire.extend_from_slice(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        3,
        &request_headers(),
    ));
    let error = rig.send_on(flow(), &wire, 0).unwrap_err();
    assert!(
        matches!(
            error,
            Error::Application(application::Error::Limit {
                field: "max_streams",
                ..
            })
        ),
        "{error:?}"
    );
}

fn capacity_limited_rig(max_source_spans: usize) -> Rig {
    rig_bounded(
        application::Limits {
            max_buffer_bytes: 16 * 1024,
            max_source_spans,
            ..application::Limits::default()
        },
        Limits {
            max_header_bytes: 256,
            max_headers: 8,
            max_table_bytes: 1024,
            ..Limits::default()
        },
    )
}

#[test]
fn consumed_frames_release_capacity() {
    let mut rig = capacity_limited_rig(128);
    handshake(&mut rig);
    rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    for _ in 0..48 {
        rig.send(&frame(DATA, 0, 1, &[b'x'; 1024]));
    }
    rig.send(&frame(DATA, END_STREAM, 1, &[]));
    rig.recv(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &response_headers(),
    ));
    rig.client_close(false).server_close(false);
    let (events, summary) = rig.finish();
    let request = events
        .iter()
        .find_map(|event| match event {
            Event::Message(message) if message.kind == MessageKind::Request => Some(message),
            _ => None,
        })
        .unwrap();
    assert_eq!(request.body_bytes, 48 * 1024);
    assert_eq!(request.status, Status::Complete);
    assert_eq!(summary.issues, 0);
}

#[test]
fn replaced_connections_release_capacity() {
    let scenarios: [fn(&mut Rig); 4] = [
        |rig| {
            handshake(rig);
            get_exchange(rig);
            rig.client_close(false).server_close(false);
        },
        |rig| {
            handshake(rig);
            rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
            let pending = frame(DATA, 0, 1, &[b'x'; 4096]);
            rig.send(&pending[..pending.len() - 1]);
        },
        |rig| {
            let wire = [
                CLIENT_PREFACE,
                settings(&[]).as_slice(),
                frame(CONTINUATION, END_HEADERS, 1, &[0x82]).as_slice(),
            ]
            .concat();
            rig.send(&wire);
        },
        |rig| {
            let wire = [
                CLIENT_PREFACE,
                settings(&[]).as_slice(),
                &frame(HEADERS, END_HEADERS, 1, &request_headers())[..5],
            ]
            .concat();
            rig.send(&wire);
            rig.event(application::Event::Gap {
                flow: flow(),
                stream: 0,
                generation: rig.generation,
            });
        },
    ];
    for scenario in scenarios {
        let mut rig = capacity_limited_rig(16);
        for generation in 0..32 {
            rig.generation = generation;
            scenario(&mut rig);
        }
        rig.generation += 1;
        handshake(&mut rig);
        get_exchange(&mut rig);
        rig.client_close(false).server_close(false);
        let (_, summary) = rig.finish();
        assert!(summary.complete_messages >= 2);
    }
}

fn numbers(set: Option<&crate::analysis::provenance::SourceSet>) -> Vec<u64> {
    set.map_or_else(Vec::new, |set| {
        set.frames().iter().map(|frame| frame.number).collect()
    })
}

fn evidence(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .map(|event| match event {
            Event::Issue(issue) => format!(
                "issue {} number={} wire={} sources={:?}",
                issue.code,
                issue.number,
                issue
                    .wire
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                numbers(issue.sources.as_ref()),
            ),
            Event::Message(message) => format!(
                "message stream={} sources={:?} compression={:?}",
                message.http2_stream_id,
                numbers(Some(&message.sources)),
                numbers(message.compression_sources.as_ref()),
            ),
            Event::Frame(frame) => format!(
                "frame type={} sources={:?}",
                frame.header.frame_type,
                numbers(Some(&frame.sources)),
            ),
            Event::Connection(connection) => format!(
                "connection windows={}/{} upgrade_sources={:?}",
                connection.client_window,
                connection.server_window,
                numbers(connection.upgrade_sources.as_ref()),
            ),
        })
        .collect()
}

fn counts(summary: &Summary) -> String {
    format!(
        "connections={} prior={} upgraded={} unsupported={} frames={} streams={} messages={} complete={} incomplete={} malformed={} limited={} issues={}",
        summary.connections,
        summary.prior_knowledge_connections,
        summary.upgraded_connections,
        summary.unsupported_connections,
        summary.frames,
        summary.streams,
        summary.messages,
        summary.complete_messages,
        summary.incomplete_messages,
        summary.malformed_messages,
        summary.limited_messages,
        summary.issues,
    )
}

fn limit_field(error: &Error) -> &'static str {
    match error {
        Error::Application(application::Error::Limit { field, .. }) => field,
        other => panic!("expected a limit error, got {other:?}"),
    }
}

#[test]
fn evidence_tracks_source_frames() {
    let mut rig = rig();
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    rig.send(&preface[..30]);
    rig.send(&preface[30..]);
    let mut server = settings(&[]);
    server.extend_from_slice(&settings_ack());
    rig.recv(&server);
    rig.send(&settings_ack());
    let request = frame(HEADERS, END_HEADERS | END_STREAM, 1, &request_headers());
    rig.send(&request[..12]);
    rig.send(&request[12..]);
    let mut response = frame(HEADERS, END_HEADERS, 1, &response_headers());
    response.extend_from_slice(&frame(DATA, END_STREAM, 1, b"hello"));
    rig.recv(&response);
    rig.send(&window_update(0, 0));
    let (events, _) = rig.finish();
    pin_lines(
        &evidence(&events),
        &[
            "frame type=4 sources=[1, 2]",
            "frame type=4 sources=[3]",
            "frame type=4 sources=[3]",
            "frame type=4 sources=[4]",
            "frame type=1 sources=[5, 6]",
            "message stream=1 sources=[5, 6] compression=[5, 6]",
            "frame type=1 sources=[7]",
            "frame type=0 sources=[7]",
            "message stream=1 sources=[7] compression=[7]",
            "issue frame_invalid number=8 wire=00000408000000000000000000 sources=[8]",
            "connection windows=65535/65530 upgrade_sources=[]",
        ],
    );
}

#[test]
fn summary_counts_each_message_outcome() {
    type Scenario = fn(&mut Rig);
    let scenarios: [(&str, Scenario); 4] = [
        ("complete", |rig| {
            handshake(rig);
            get_exchange(rig);
            rig.client_close(false).server_close(false);
        }),
        ("malformed", |rig| {
            handshake(rig);
            rig.send(&frame(
                HEADERS,
                END_HEADERS | END_STREAM,
                1,
                &request_headers(),
            ));
            rig.recv(&frame(
                HEADERS,
                END_HEADERS,
                1,
                &response_headers_with_content_length(b"5"),
            ));
            rig.recv(&frame(DATA, END_STREAM, 1, b"abc"));
            rig.client_close(false).server_close(false);
        }),
        ("limited", |rig| {
            handshake(rig);
            rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
            rig.send(&frame(HEADERS, END_HEADERS, 3, &request_headers()));
        }),
        ("incomplete", |rig| {
            handshake(rig);
            rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
        }),
    ];
    let actual: Vec<String> = scenarios
        .into_iter()
        .map(|(name, scenario)| {
            let mut rig = rig_with(Limits {
                max_active_streams: 1,
                ..Limits::default()
            });
            scenario(&mut rig);
            let (_, summary) = rig.finish();
            format!("{name}: {}", counts(&summary))
        })
        .collect();
    pin_lines(
        &actual,
        &[
            "complete: connections=1 prior=1 upgraded=0 unsupported=0 frames=7 streams=1 messages=2 complete=2 incomplete=0 malformed=0 limited=0 issues=0",
            "malformed: connections=1 prior=1 upgraded=0 unsupported=0 frames=7 streams=1 messages=2 complete=1 incomplete=0 malformed=1 limited=0 issues=1",
            "limited: connections=1 prior=1 upgraded=0 unsupported=0 frames=6 streams=1 messages=1 complete=0 incomplete=0 malformed=0 limited=1 issues=1",
            "incomplete: connections=1 prior=1 upgraded=0 unsupported=0 frames=5 streams=1 messages=1 complete=0 incomplete=1 malformed=0 limited=0 issues=1",
        ],
    );
}

#[test]
fn application_limits_stop_the_collector() {
    let cases: [(&str, application::Limits); 4] = [
        (
            "max_messages",
            application::Limits {
                max_messages: 1,
                ..application::Limits::default()
            },
        ),
        (
            "max_buffer_bytes",
            application::Limits {
                max_buffer_bytes: 2048,
                ..application::Limits::default()
            },
        ),
        (
            "max_retained_bytes",
            application::Limits {
                max_retained_bytes: 2048,
                ..application::Limits::default()
            },
        ),
        (
            "max_source_spans",
            application::Limits {
                max_source_spans: 2,
                ..application::Limits::default()
            },
        ),
    ];
    for (expected, app) in cases {
        let mut rig = rig_bounded(app, Limits::default());
        let wire = [
            {
                let mut preface = CLIENT_PREFACE.to_vec();
                preface.extend_from_slice(&settings(&[]));
                preface
            },
            frame(HEADERS, END_HEADERS, 1, &request_headers()),
            frame(HEADERS, END_HEADERS, 3, &request_headers()),
            frame(HEADERS, END_HEADERS, 5, &request_headers()),
        ];
        let error = wire
            .iter()
            .find_map(|bytes| rig.send_on(flow(), bytes, 0).err())
            .unwrap_or_else(|| panic!("{expected} was never enforced"));
        assert_eq!(limit_field(&error), expected);
    }
}

#[test]
fn settings_ack_waits_for_peer() {
    let mut rig = rig();
    rig.send(CLIENT_PREFACE);
    let mut server = settings(&[]);
    server.extend_from_slice(&settings_ack());
    rig.recv(&server);
    rig.send(&settings(&[]));
    rig.send(&settings_ack());
    rig.client_close(false).server_close(false);
    let (events, _) = rig.finish();
    pin(
        &events,
        &[
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "frame type=4 stream=0",
            "connection PriorKnowledge Complete streams=0 frames=4 issues=0 pending_settings=0 pending_pings=0",
        ],
    );
}

#[test]
fn expired_deadline_stops_analysis() {
    let mut rig = rig();
    rig.deadline = Some(crate::budget::Deadline::immediate(None));
    let error = rig.send_on(flow(), CLIENT_PREFACE, 0).unwrap_err();
    assert!(matches!(error, Error::Analysis(_)), "{error:?}");
}

#[test]
fn transport_faults_isolate_connection_generations() {
    let mut rig = rig();
    let forward = flow();
    let reverse = forward.reverse();
    let mut other = forward.clone();
    other.flow.source_port += 1;
    rig.send_stream(forward.clone(), 9, 0, CLIENT_PREFACE)
        .unwrap();
    rig.send_stream(reverse, 2, 4, CLIENT_PREFACE).unwrap();
    rig.send_stream(other.clone(), 5, 0, CLIENT_PREFACE)
        .unwrap();
    rig.send_stream(other.reverse(), 5, 0, &settings(&[]))
        .unwrap();
    rig.send_stream(other.clone(), 5, 0, &settings(&[]))
        .unwrap();
    rig.event(application::Event::Gap {
        flow: forward.clone(),
        stream: 9,
        generation: 0,
    });
    let failures: Vec<_> = rig
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Issue(issue) if issue.code == IssueCode::TcpGap => {
                Some((issue.stream, issue.generation))
            }
            _ => None,
        })
        .collect();
    assert_eq!(failures, [(2, 4), (9, 0)]);
    let after_failure = rig.events.len();
    rig.event(application::Event::Gap {
        flow: forward,
        stream: 9,
        generation: 0,
    });
    assert_eq!(rig.events.len(), after_failure);
    rig.send_stream(
        other,
        5,
        0,
        &frame(HEADERS, END_HEADERS | END_STREAM, 1, &request_headers()),
    )
    .unwrap();
    assert!(rig.events.iter().any(|event| matches!(event, Event::Message(message) if message.stream == 5 && message.http2_stream_id == 1)));
}

#[test]
fn flow_cleanup_visits_owned_flows() {
    for population in [8u16, 256, 1000] {
        let mut rig = rig();
        let forward = flow();
        rig.send_stream(forward.clone(), 1, 0, CLIENT_PREFACE)
            .unwrap();
        rig.send_stream(forward.reverse(), 1, 0, &settings(&[]))
            .unwrap();
        for index in 0..population {
            let mut other = flow();
            other.flow.source_port = 10_000 + index;
            rig.collector
                .associate_flow(other, (u64::from(index) + 100, 0));
        }
        FAILURE_LOOKUPS.with(|count| count.set(0));
        REPLACEMENT_FLOWS.with(|count| count.set(0));
        rig.send_stream(forward.clone(), 1, 1, CLIENT_PREFACE)
            .unwrap();
        assert_eq!(REPLACEMENT_FLOWS.with(std::cell::Cell::get), 2);
        assert_eq!(
            rig.collector.flows.flow_to_connection.len(),
            population as usize + 1
        );
        rig.event(application::Event::Gap {
            flow: forward,
            stream: 1,
            generation: 1,
        });
        assert_eq!(FAILURE_LOOKUPS.with(std::cell::Cell::get), 2);
        assert_eq!(
            rig.collector.flows.flow_to_connection.len(),
            population as usize + 1
        );
    }
}

#[test]
fn generation_removal_preserves_reassigned_flows() {
    let mut rig = rig();
    let key = flow();
    rig.collector.associate_flow(key.clone(), (1, 0));
    rig.collector.associate_flow(key.clone(), (2, 1));
    rig.collector.forget_connection_flows((1, 0));
    assert_eq!(rig.collector.flows.get(&key), Some((2, 1)));
    rig.collector.forget_connection_flows((2, 1));
    assert_eq!(rig.collector.flows.get(&key), None);
}

#[test]
fn termination_releases_state_and_preserves_evidence() {
    for mode in 0..3 {
        let mut rig = rig();
        handshake(&mut rig);
        rig.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
        rig.send(&settings(&[(1, 1024)]));
        rig.send(&frame(PING, 0, 0, b"12345678"));
        let partial = frame(DATA, 0, 1, &[7; 4096]);
        if mode != 2 {
            rig.send(&partial[..partial.len() - 1]);
        }
        assert!(rig.collector.resources.budget.live() > 2 * budget::DIR_OVERHEAD);
        match mode {
            0 => rig.event(application::Event::Gap {
                flow: flow(),
                stream: 0,
                generation: 0,
            }),
            1 => rig.event(application::Event::Closed {
                flow: flow(),
                stream: 0,
                generation: 0,
                reset: true,
            }),
            _ => rig.send(&frame(CONTINUATION, 4, 1, b"bad")),
        };
        assert_eq!(
            rig.collector.resources.budget.live(),
            2 * budget::DIR_OVERHEAD,
            "mode {mode}"
        );
        if mode != 2 {
            assert!(rig.events.iter().any(|event| matches!(event, Event::Issue(issue) if issue.code == IssueCode::UnconsumedBytes && issue.wire == partial[..partial.len() - 1])));
            assert!(rig.events.iter().any(
                |event| matches!(event, Event::Message(message) if message.http2_stream_id == 1)
            ));
        }
        let count = rig.events.len();
        rig.event(application::Event::Gap {
            flow: flow(),
            stream: 0,
            generation: 0,
        });
        rig.event(application::Event::Closed {
            flow: flow(),
            stream: 0,
            generation: 0,
            reset: true,
        });
        assert_eq!(rig.events.len(), count);
        assert_eq!(
            rig.collector.resources.budget.live(),
            2 * budget::DIR_OVERHEAD
        );
        let (events, _) = rig.finish();
        let connection = events
            .iter()
            .find_map(|event| match event {
                Event::Connection(connection) => Some(connection),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            (connection.pending_settings, connection.pending_pings),
            (1, 1)
        );
    }
}

#[test]
fn trailing_eviction_avoids_transport_fault() {
    let mut rig = rig();
    handshake(&mut rig);
    let run = RunSummary {
        trailing_tcp_events: vec![crate::analysis::TcpEventRecord {
            stream: 0,
            generation: 0,
            direction_generation: 0,
            decrypted_tls: false,
            tls_client: None,
            tls_alpn: None,
            delivery_frame: None,
            event: crate::analysis::reassembly::tcp::Event::Evicted {
                flow: flow(),
                pending_bytes: 3,
                reason: crate::analysis::reassembly::tcp::EvictionReason::Flush,
            },
        }],
        ..RunSummary::default()
    };
    let output = rig.collector.finish(&run).unwrap().0;
    assert!(
        !output.iter().any(
            |event| matches!(event, Event::Issue(issue) if issue.code == IssueCode::TcpEvicted)
        )
    );
    assert!(
        output
            .iter()
            .any(|event| matches!(event, Event::Connection(_)))
    );
}

fn hpack_table_update(size: u32) -> Vec<u8> {
    if size < 31 {
        return vec![0x20 | size as u8];
    }
    let mut out = vec![0x3f];
    let mut rem = size - 31;
    while rem >= 128 {
        out.push((rem as u8 & 0x7f) | 0x80);
        rem >>= 7;
    }
    out.push(rem as u8);
    out
}

#[test]
fn settings_deduplicate_invalid_codes_and_apply_window_deltas() {
    let mut server_push = rig();
    handshake(&mut server_push);
    server_push.recv(&settings(&[(ENABLE_PUSH, 0), (ENABLE_PUSH, 1)]));
    let (events, _) = server_push.finish();
    let role_issues = events
        .iter()
        .filter(|event| matches!(event, Event::Issue(issue) if issue.code == IssueCode::SettingsEnablePushRole))
        .count();
    assert_eq!(role_issues, 1);
    let conn = events
        .iter()
        .find_map(|event| match event {
            Event::Connection(conn) => Some(conn),
            _ => None,
        })
        .unwrap();
    assert!(!conn.server_settings.enable_push);

    let mut invalid_push = rig();
    handshake(&mut invalid_push);
    invalid_push.send(&settings(&[(ENABLE_PUSH, 2), (ENABLE_PUSH, 3)]));
    let (events, _) = invalid_push.finish();
    let value_issues = events
        .iter()
        .filter(|event| matches!(event, Event::Issue(issue) if issue.code == IssueCode::SettingsEnablePushValue))
        .count();
    assert_eq!(value_issues, 1);
    let conn = events
        .iter()
        .find_map(|event| match event {
            Event::Connection(conn) => Some(conn),
            _ => None,
        })
        .unwrap();
    assert!(conn.client_settings.enable_push);

    let mut window = rig();
    handshake(&mut window);
    window.recv(&settings(&[
        (INITIAL_WINDOW_SIZE, WINDOW_MAX as u32),
        (INITIAL_WINDOW_SIZE, 100),
    ]));
    window.send(&settings_ack());
    window.send(&frame(HEADERS, END_HEADERS, 1, &request_headers()));
    window.recv(&settings(&[
        (INITIAL_WINDOW_SIZE, 200),
        (INITIAL_WINDOW_SIZE, 250),
    ]));
    window.send(&settings_ack());
    window.send(&frame(DATA, 0, 1, &[0u8; 250]));
    assert!(
        !window
            .events
            .iter()
            .any(|event| matches!(event, Event::Issue(issue) if issue.code == IssueCode::StreamWindowExceeded))
    );
    window.send(&frame(DATA, END_STREAM, 1, &[0u8; 1]));
    assert!(
        window
            .events
            .iter()
            .any(|event| matches!(event, Event::Issue(issue) if issue.code == IssueCode::StreamWindowExceeded))
    );
}

#[test]
fn max_header_list_size_emits_advisory() {
    let mut rig = rig();
    handshake(&mut rig);
    rig.recv(&settings(&[(MAX_HEADER_LIST_SIZE, 32)]));
    rig.send(&settings_ack());
    rig.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    let (events, _) = rig.finish();
    assert!(events.iter().any(|event| matches!(
        event,
        Event::Issue(issue) if issue.code == IssueCode::HeaderListSizeAdvisory
    )));
}

#[test]
fn hpack_table_size_updates_enforce_causal_minimums_and_uncertainty() {
    let mut missing_shrink = rig();
    handshake(&mut missing_shrink);
    missing_shrink.recv(&settings(&[
        (HEADER_TABLE_SIZE, 128),
        (HEADER_TABLE_SIZE, 512),
    ]));
    missing_shrink.recv(&settings(&[
        (HEADER_TABLE_SIZE, 64),
        (HEADER_TABLE_SIZE, 8192),
    ]));
    let mut block = hpack_table_update(8192);
    block.extend_from_slice(&request_headers());
    missing_shrink.send(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block));
    let (events, _) = missing_shrink.finish();
    assert!(events.iter().any(|event| matches!(
        event,
        Event::Issue(issue) if issue.code == IssueCode::HpackDecode
    )));

    let mut prefix_only = rig();
    handshake(&mut prefix_only);
    prefix_only.recv(&settings(&[(HEADER_TABLE_SIZE, 128)]));
    prefix_only.recv(&settings(&[
        (HEADER_TABLE_SIZE, 64),
        (HEADER_TABLE_SIZE, 8192),
    ]));
    prefix_only.recv(&settings(&[(HEADER_TABLE_SIZE, 32)]));
    let mut first = hpack_table_update(64);
    first.extend_from_slice(&hpack_table_update(8192));
    first.extend_from_slice(&request_headers());
    prefix_only.send(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &first));
    assert!(
        !prefix_only
            .events
            .iter()
            .any(|event| matches!(event, Event::Issue(_)))
    );
    prefix_only.send(&settings_ack());
    prefix_only.send(&settings_ack());
    prefix_only.send(&settings_ack());
    prefix_only.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        3,
        &request_headers(),
    ));
    let (events, _) = prefix_only.finish();
    assert!(events.iter().any(|event| matches!(
        event,
        Event::Issue(issue) if issue.code == IssueCode::HpackDecode
    )));

    let mut uncertain = rig();
    handshake(&mut uncertain);
    uncertain.recv(&settings(&[(HEADER_TABLE_SIZE, 128)]));
    uncertain.recv(&settings(&[(HEADER_TABLE_SIZE, 8192)]));
    let mut shrink = hpack_table_update(128);
    shrink.extend_from_slice(&hpack_table_update(512));
    shrink.extend_from_slice(&request_headers());
    uncertain.send(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &shrink));
    let mut grow = hpack_table_update(8192);
    grow.extend_from_slice(&request_headers());
    uncertain.send(&frame(HEADERS, END_HEADERS | END_STREAM, 3, &grow));
    let (events, _) = uncertain.finish();
    assert!(events.iter().any(|event| matches!(
        event,
        Event::Issue(issue) if issue.code == IssueCode::HpackTableSizeOrdering
    )));
}

#[test]
fn retained_budget_enforces_frame_issue_and_connection_charges() {
    let decoded_charge = |bytes: usize| bytes.saturating_mul(32).saturating_add(4096);
    let settings_pairs: Vec<(u16, u32)> = (0..16).map(|index| (0xff00 + index, 1)).collect();
    let settings_frame = settings(&settings_pairs);
    let mut base = CLIENT_PREFACE.to_vec();
    base.extend_from_slice(&settings_frame);
    let exact_frame_cost = decoded_charge(
        settings_frame.len()
            + settings_pairs.len() * size_of::<crate::protocol::application::http2::Setting>()
            + budget::EVENT_OVERHEAD
            + budget::SET_OVERHEAD
            + budget::SPAN_OVERHEAD,
    );
    let mut rig_under = rig_bounded(
        application::Limits {
            max_retained_bytes: exact_frame_cost - 1,
            ..application::Limits::default()
        },
        Limits::default(),
    );
    assert!(matches!(
        rig_under.send_on(flow(), &base, 0),
        Err(Error::Application(application::Error::Limit {
            field: "max_retained_bytes",
            ..
        }))
    ));
    let mut rig_exact = rig_bounded(
        application::Limits {
            max_retained_bytes: exact_frame_cost,
            ..application::Limits::default()
        },
        Limits::default(),
    );
    assert!(rig_exact.send_on(flow(), &base, 0).is_ok());

    let bad_preface = b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n";
    let issue_detail = "client connection preface does not match the HTTP/2 magic";
    let exact_issue_cost = decoded_charge(
        bad_preface.len() + issue_detail.len() + budget::ISSUE_OVERHEAD + budget::EVENT_OVERHEAD,
    ) + decoded_charge(budget::SET_OVERHEAD + budget::SPAN_OVERHEAD);
    let mut rig_issue_under = rig_bounded(
        application::Limits {
            max_retained_bytes: exact_issue_cost - 1,
            ..application::Limits::default()
        },
        Limits::default(),
    );
    assert!(matches!(
        rig_issue_under.send_on(flow(), bad_preface, 0),
        Err(Error::Application(application::Error::Limit {
            field: "max_retained_bytes",
            ..
        }))
    ));
    let mut rig_issue_exact = rig_bounded(
        application::Limits {
            max_retained_bytes: exact_issue_cost,
            ..application::Limits::default()
        },
        Limits::default(),
    );
    assert!(rig_issue_exact.send_on(flow(), bad_preface, 0).is_ok());

    let switching =
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    let mut preface = CLIENT_PREFACE.to_vec();
    preface.extend_from_slice(&settings(&[]));
    let run_h2c = |max_retained_bytes: usize, include_finish: bool| -> Result<(), Error> {
        let mut r = rig_bounded(
            application::Limits {
                max_retained_bytes,
                ..application::Limits::default()
            },
            Limits::default(),
        );
        r.send_on(flow(), upgrade_offer(), 0)?;
        r.send_on(flow().reverse(), switching, 0)?;
        r.send_on(flow(), &preface, 0)?;
        r.send_on(flow().reverse(), &settings(&[]), 0)?;
        r.send_on(flow().reverse(), &settings_ack(), 0)?;
        r.send_on(flow(), &settings_ack(), 0)?;
        r.send_on(
            flow().reverse(),
            &frame(HEADERS, END_HEADERS | END_STREAM, 1, &response_headers()),
            0,
        )?;
        r.client_close(false).server_close(false);
        if include_finish {
            r.collector.finish(&RunSummary::default())?;
        }
        Ok(())
    };
    let min_budget = |include_finish: bool| {
        let mut lo = 0usize;
        let mut hi = 1 << 20;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if run_h2c(mid, include_finish).is_ok() {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        lo
    };
    let before_finish = min_budget(false);
    let with_finish = min_budget(true);
    let connection_headroom = decoded_charge(
        budget::EVENT_OVERHEAD
            + budget::MESSAGE_OVERHEAD
            + switching.len()
            + budget::SET_OVERHEAD
            + budget::SPAN_OVERHEAD,
    );
    assert_eq!(with_finish - before_finish, connection_headroom);
}

#[test]
fn body_sink_streams_unpadded_concurrent_data_and_propagates_errors() {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    const PADDED: u8 = 0x8;

    type CapturedBodies = BTreeMap<(u32, u64), (Option<Vec<u8>>, Vec<u8>)>;
    let captured: Rc<RefCell<CapturedBodies>> = Rc::new(RefCell::new(BTreeMap::new()));
    let sink_captured = Rc::clone(&captured);

    let mut harness = rig();
    harness.collector = harness.collector.with_body_sink(move |chunk| {
        let mut map = sink_captured.borrow_mut();
        let entry = map
            .entry((chunk.http2_stream_id, chunk.message_index))
            .or_insert_with(|| (chunk.request_target.map(<[u8]>::to_vec), Vec::new()));
        entry.1.extend_from_slice(chunk.bytes);
        Ok(())
    });
    handshake(&mut harness);

    let mut req1 = vec![0x82, 0x86];
    req1.extend_from_slice(&literal(b":path", b"/files/alpha.bin"));
    req1.extend_from_slice(&authority(b"example.test"));
    let mut req3 = vec![0x82, 0x86];
    req3.extend_from_slice(&literal(b":path", b"/files/beta.txt"));
    req3.extend_from_slice(&authority(b"example.test"));

    harness.send(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &req1));
    harness.send(&frame(HEADERS, END_HEADERS | END_STREAM, 3, &req3));
    harness.recv(&frame(HEADERS, END_HEADERS, 1, &response_headers()));
    harness.recv(&frame(HEADERS, END_HEADERS, 3, &response_headers()));

    // Padded DATA on stream 1: pad_len=4, data=b"ALPH", 4 zero pad bytes.
    let mut padded_1 = vec![4u8];
    padded_1.extend_from_slice(b"ALPH");
    padded_1.extend_from_slice(&[0u8; 4]);
    harness.recv(&frame(DATA, PADDED, 1, &padded_1));

    // Unpadded DATA on stream 3, interleaved with stream 1.
    harness.recv(&frame(DATA, 0, 3, b"BETA-1-"));
    harness.recv(&frame(DATA, END_STREAM, 1, b"A-END"));
    let mut padded_3 = vec![2u8];
    padded_3.extend_from_slice(b"2");
    padded_3.extend_from_slice(&[0u8; 2]);
    harness.recv(&frame(DATA, PADDED | END_STREAM, 3, &padded_3));

    let (_events, summary) = harness.finish();
    assert_eq!(summary.complete_messages, 4);

    let map = captured.borrow();
    assert_eq!(map.len(), 2);
    let stream1 = map.iter().find(|((sid, _), _)| *sid == 1).unwrap().1;
    let stream3 = map.iter().find(|((sid, _), _)| *sid == 3).unwrap().1;
    assert_eq!(stream1.0.as_deref(), Some(b"/files/alpha.bin".as_slice()));
    assert_eq!(stream1.1, b"ALPHA-END");
    assert_eq!(stream3.0.as_deref(), Some(b"/files/beta.txt".as_slice()));
    assert_eq!(stream3.1, b"BETA-1-2");

    // Verify sink errors abort processing cleanly.
    let mut failing = rig();
    failing.collector = failing.collector.with_body_sink(|_| {
        Err(crate::error::BoundaryError::new(
            "budget exceeded",
            crate::error::Classification::new(
                crate::error::Code::InternalHttp2Failed,
                crate::error::Kind::Policy,
                None,
            ),
            Vec::new(),
        ))
    });
    handshake(&mut failing);
    failing.send(&frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &request_headers(),
    ));
    failing.recv(&frame(HEADERS, END_HEADERS, 1, &response_headers()));
    let err = failing
        .send_on(flow().reverse(), &frame(DATA, END_STREAM, 1, b"boom"), 0)
        .expect_err("sink error should propagate");
    assert!(
        matches!(err, Error::Output(ref inner) if inner.to_string().contains("budget exceeded"))
    );
}

#[test]
fn request_path_retention_is_opt_in_and_early_response_keeps_request_meta() {
    use std::cell::RefCell;
    use std::rc::Rc;
    type CapturedChunk = (u32, Option<Vec<u8>>, Option<Vec<u8>>, Vec<u8>);

    let mut default_rig = rig();
    handshake(&mut default_rig);
    let mut req = vec![0x83, 0x86]; // :method POST, :scheme http
    req.extend_from_slice(&literal(b":path", b"/uploads/item.bin"));
    req.extend_from_slice(&authority(b"example.test"));
    default_rig.send(&frame(HEADERS, END_HEADERS, 1, &req));

    let mut push = 2u32.to_be_bytes().to_vec();
    push.extend_from_slice(&request_headers());
    default_rig.recv(&frame(PUSH_PROMISE, END_HEADERS, 1, &push));

    let conn = default_rig.collector.connections.values().next().unwrap();
    let connection::Phase::Active(active) = &conn.phase else {
        panic!("expected active HTTP/2 connection");
    };
    assert!(
        active.streams.open_get(1).unwrap().path.is_none(),
        "request stream path must not be retained without a body sink"
    );
    assert!(
        active.streams.open_get(2).unwrap().path.is_none(),
        "promised stream path must not be retained without a body sink"
    );

    let captured: Rc<RefCell<Vec<CapturedChunk>>> = Rc::new(RefCell::new(Vec::new()));
    let sink_captured = Rc::clone(&captured);
    let mut sink_rig = rig();
    sink_rig.collector = sink_rig.collector.with_body_sink(move |chunk| {
        sink_captured.borrow_mut().push((
            chunk.http2_stream_id,
            chunk.request_method.map(<[u8]>::to_vec),
            chunk.request_target.map(<[u8]>::to_vec),
            chunk.bytes.to_vec(),
        ));
        Ok(())
    });
    handshake(&mut sink_rig);
    sink_rig.send(&frame(HEADERS, END_HEADERS, 1, &req));
    sink_rig.recv(&frame(HEADERS, END_HEADERS, 1, &response_headers()));
    sink_rig.recv(&frame(DATA, END_STREAM, 1, b"early-resp"));

    let chunks = captured.borrow();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].0, 1);
    assert_eq!(chunks[0].1.as_deref(), Some(b"POST".as_slice()));
    assert_eq!(
        chunks[0].2.as_deref(),
        Some(b"/uploads/item.bin".as_slice())
    );
    assert_eq!(chunks[0].3, b"early-resp");
}
