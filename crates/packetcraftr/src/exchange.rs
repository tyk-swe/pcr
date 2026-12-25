// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Exchange: transmitting packets with capture armed first, then collecting correlated frames.

mod accumulator;
mod capture;
mod correlation;
mod engine;
mod error;
mod evidence;
mod executor;
mod index;
mod plan;
mod report;
mod request;
mod shutdown;
mod window;
mod workflow;

pub(crate) use accumulator::{
    Accumulator, ProcessContext, ProcessOutcome, WorkflowResponseMatcher, WorkflowStopPredicate,
};
pub(crate) use engine::WorkflowExchange;
pub use error::Error;
pub use evidence::{Event, Response};
pub(crate) use evidence::{Observed, WorkflowEvidence};
pub(crate) use plan::Prepared;
pub use report::{Aggregate, Collector, Report};
pub(crate) use request::Step;
pub use request::{
    Collection, DEFAULT_MAX_RESPONSES, DEFAULT_MAX_UNMATCHED_FRAMES, Parameters, Request,
    StopCondition,
};
pub(crate) use shutdown::CaptureGuard;
pub(crate) use window::Window;
pub(crate) use workflow::{WorkflowExecutor, WorkflowStep};
