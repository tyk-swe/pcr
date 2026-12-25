// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded offline capture analysis.

mod adapter;
pub mod application;
mod conversation_index;
pub mod dns;
mod error;
pub mod expert;
pub mod export;
pub mod fidelity;
pub mod first_hop;
pub mod follow;
pub mod forwarding;
pub mod http;
pub mod http2;
pub mod http3;
mod http_headers;
pub mod inventory;
pub mod keylog;
pub mod messages;
mod pipeline;
pub mod provenance;
pub mod quic;
pub mod reassembly;
pub mod scope;
mod serial;
mod session;
pub mod stats;
mod stream;
pub mod tls;
mod tls_decrypt;

pub use error::{Constraint, Error};
pub use pipeline::{
    ClockReport, Conversation, DerivedDatagram, FramePipeline, FrameRecord, IpCounters,
    IpDatagramOutcome, IpEvent, IpEventRecord, IpFamilyCounters, IpReassemblyReport, Limits,
    Options, Plan, Summary, TcpEventRecord, TcpView, UdpView, run, run_observations,
    run_with_ip_events,
};
pub use session::{Collector, CollectorNeeds, Outcome, Pass, Session, SessionOptions};
pub use stream::{Endpoint, FlowKey, ScopedFlowKey, StreamRef, StreamTransport};
