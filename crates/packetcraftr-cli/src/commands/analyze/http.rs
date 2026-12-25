// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Bodies are counted and discarded, never retained.

pub(in crate::commands) mod arguments;
pub(in crate::commands) mod output;
mod rendering;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use packetcraftr_core::analysis::http::{Collector, Event, Status};

use self::arguments::Args;
use self::output as wire;
use crate::commands::analyze::http_objects::{ChunkMeta, MessageMeta, ObjectExporter, Protocol};
use crate::commands::offline_analysis::{
    Inspection, complete_application, inspect_with_budget, require_tcp_stream,
};
use crate::errors::CliError;
use crate::output::contract::Command;

use crate::output::contract::PublishedType;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "httpSuccess",
            command: "http",
            rust_types: &["crate::commands::analyze::http::output::Report"],
            events: &[],
            example: "examples/documents/output-http-success.json",
        },
        PublishedType {
            definition: "httpStreamSuccess",
            command: "http",
            rust_types: &[
                "crate::commands::analyze::http::output::Issue",
                "crate::commands::analyze::http::output::Message",
                "crate::commands::analyze::http::output::Report",
                "crate::commands::offline_analysis::output::reassembly::Event",
            ],
            events: &[
                "complete",
                "http_message",
                "http_stream_issue",
                "ip_datagram_completed",
                "ip_datagram_incomplete",
                "ip_overlap_resolved",
            ],
            example: "examples/documents/output-http-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn run_time(&self) -> Option<&dyn crate::command_options::Bounded> {
        Some(&self.limits)
    }

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(settings, self, [max_http_body_bytes: Bytes @ Operation]);
        self.application.resources(settings);
        self.limits.resources(
            settings,
            crate::command_options::AnalysisStages::with_tcp(true),
        );
    }

    fn run(
        self,
        invocation: &crate::invocation::Invocation,
    ) -> Result<crate::commands::CommandExit, CliError> {
        run(invocation, self).map(|()| crate::commands::CommandExit::SUCCESS)
    }
}

fn run(invocation: &crate::invocation::Invocation, args: Args) -> Result<(), CliError> {
    let stream = &invocation.output;
    let application = args.application.limits()?;
    let budget = Rc::new(Cell::new(application.max_output_bytes()));
    let mut ports = args.http_ports;
    ports.extend([80, 8080]);
    let mut collector = Collector::new(application.core(), ports, args.max_http_body_bytes)
        .map_err(CliError::classified)?;
    let selector = require_tcp_stream(args.stream.as_ref(), "HTTP/1")?;
    let exporter = args
        .export_objects
        .as_deref()
        .map(|directory| {
            ObjectExporter::new(invocation, directory, Protocol::Http1, Rc::clone(&budget))
        })
        .transpose()?
        .map(|exporter| Rc::new(RefCell::new(exporter)));
    if let Some(exporter) = &exporter {
        let sink_exporter = Rc::clone(exporter);
        collector = collector.with_body_sink(move |chunk| {
            sink_exporter
                .borrow_mut()
                .write_chunk(
                    ChunkMeta {
                        message_index: chunk.message_index,
                        stream: chunk.stream,
                        http2_stream_id: None,
                        request_target: chunk.request_target,
                        content_disposition: chunk.content_disposition,
                    },
                    chunk.bytes,
                )
                .map_err(CliError::into_boundary_error)
        });
    }
    let mut request_meta: HashMap<u64, (String, String)> = HashMap::new();
    let (mut messages, mut issues) = (Vec::new(), Vec::new());
    let outcome = inspect_with_budget(
        invocation,
        Inspection {
            path: &args.path,
            limits: args.limits,
            decode: &args.decode,
            application,
            selector,
        },
        budget,
        collector,
        |output, event| match event {
            Event::Message(message) => {
                let complete_status = message.status == Status::Complete;
                let mut wire_message =
                    wire::Message::try_from(*message).map_err(CliError::classified)?;
                if let Some(exporter) = &exporter {
                    let (method, status, uri) = match &wire_message.start {
                        Some(wire::StartLine::Request { method, target, .. }) => {
                            request_meta
                                .insert(wire_message.index, (method.clone(), target.clone()));
                            (Some(method.clone()), None, Some(target.clone()))
                        }
                        Some(wire::StartLine::Response { status, .. }) => {
                            let paired = wire_message
                                .request
                                .and_then(|req| request_meta.get(&req))
                                .cloned();
                            (
                                paired.as_ref().map(|(m, _)| m.clone()),
                                Some(*status),
                                paired.map(|(_, u)| u),
                            )
                        }
                        None => (None, None, None),
                    };
                    let content_type = wire_message
                        .headers
                        .iter()
                        .find(|header| header.name.eq_ignore_ascii_case("content-type"))
                        .map(|header| header.value.clone());
                    wire_message.exported_object =
                        exporter.borrow_mut().record_message(MessageMeta {
                            message_index: wire_message.index,
                            stream: wire_message.stream,
                            http2_stream_id: None,
                            method,
                            status,
                            uri,
                            content_type,
                            complete: complete_status,
                            message_status: wire_message.status.to_string(),
                        })?;
                }
                output.emit(wire_message, &mut messages, |invocation, message| {
                    rendering::render_message(invocation, message, stream.presentation())
                })
            }
            Event::Issue(issue) => output.emit(
                wire::Issue::from(issue),
                &mut issues,
                rendering::render_issue,
            ),
        },
    )?;
    let exported_objects = exporter
        .map(|exporter| {
            Rc::try_unwrap(exporter)
                .ok()
                .expect("collector dropped before publishing objects")
                .into_inner()
                .publish()
        })
        .transpose()?;
    let mut complete = wire::Complete::try_from((&outcome.run, outcome.summary, outcome.scopes))
        .map_err(CliError::classified)?;
    complete.exported_objects = exported_objects;
    complete_application(
        invocation,
        Command::Http,
        complete,
        |complete| wire::Report::from((messages, issues, complete)),
        rendering::render_complete,
    )
}
