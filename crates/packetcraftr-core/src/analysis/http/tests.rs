// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::analysis::{
    FlowKey,
    provenance::{SourceFrame, Tracker},
    scope::Interner,
};
use std::{cell::RefCell, rc::Rc, time::UNIX_EPOCH};

fn client_flow() -> ScopedFlowKey {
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

fn delivery(flow: ScopedFlowKey, frame: u64, payload: &[u8]) -> application::Delivery {
    let tracker = Tracker::new(64 * 1024, 16).unwrap();
    let sources = tracker
        .single(SourceFrame {
            number: frame,
            timestamp: UNIX_EPOCH + std::time::Duration::from_millis(frame * 10),
        })
        .unwrap();
    application::Delivery {
        flow,
        stream: 1,
        generation: 1,
        bytes: Bytes::copy_from_slice(payload),
        sources,
    }
}

#[test]
fn request_target_retention_is_opt_in_and_early_response_keeps_request_meta() {
    type CapturedChunk = (u64, Option<String>, Option<Vec<u8>>, Vec<u8>);

    let padding = "x".repeat(4096);
    let request = format!(
        "POST /uploads/doc.txt HTTP/1.1\r\nHost: example.test\r\nX-Pad: {padding}\r\nContent-Length: 100\r\n\r\nhello"
    );
    let early_response = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\n\r\ntoo large";

    let mut default_collector = Collector::new(Limits::default(), [80], 1024 * 1024).unwrap();
    let mut default_events = Vec::new();
    default_collector
        .data(
            delivery(client_flow(), 1, request.as_bytes()),
            &mut default_events,
        )
        .unwrap();
    let pending = default_collector
        .requests
        .values()
        .next()
        .and_then(VecDeque::front)
        .expect("pending request recorded");
    assert!(
        pending.target.is_none(),
        "default collector must not retain request target without a body sink"
    );

    let captured: Rc<RefCell<Vec<CapturedChunk>>> = Rc::new(RefCell::new(Vec::new()));
    let sink_captured = Rc::clone(&captured);
    let mut sink_collector = Collector::new(Limits::default(), [80], 1024 * 1024)
        .unwrap()
        .with_body_sink(move |chunk| {
            sink_captured.borrow_mut().push((
                chunk.message_index,
                chunk.request_method.map(str::to_owned),
                chunk.request_target.map(<[u8]>::to_vec),
                chunk.bytes.to_vec(),
            ));
            Ok(())
        });
    let mut sink_events = Vec::new();
    sink_collector
        .data(
            delivery(client_flow(), 1, request.as_bytes()),
            &mut sink_events,
        )
        .unwrap();
    let pending = sink_collector
        .requests
        .values()
        .next()
        .and_then(VecDeque::front)
        .expect("pending request recorded");
    assert_eq!(
        pending.target.as_deref(),
        Some(b"/uploads/doc.txt".as_slice())
    );

    sink_collector
        .data(
            delivery(client_flow().reverse(), 2, early_response),
            &mut sink_events,
        )
        .unwrap();
    assert_eq!(sink_events.len(), 1);
    assert!(matches!(
        &sink_events[0],
        Event::Message(msg) if msg.request == Some(1) && msg.status == Status::Complete
    ));
    let chunks = captured.borrow();
    let response_chunk = chunks
        .iter()
        .find(|(_, _, _, body)| body == b"too large")
        .expect("early response body delivered to sink");
    assert_eq!(response_chunk.1.as_deref(), Some("POST"));
    assert_eq!(
        response_chunk.2.as_deref(),
        Some(b"/uploads/doc.txt".as_slice())
    );
}
