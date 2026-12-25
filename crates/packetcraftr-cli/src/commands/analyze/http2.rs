// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod arguments;
pub(in crate::commands) mod output;
mod rendering;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use packetcraftr_core::analysis::http2::{Collector, Event, MessageKind, Status};

use self::arguments::Args;
use self::output as wire;
use crate::commands::analyze::http::output as http1;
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
            definition: "http2Success",
            command: "http2",
            rust_types: &["crate::commands::analyze::http2::output::Report"],
            events: &[],
            example: "examples/documents/output-http2-success.json",
        },
        PublishedType {
            definition: "http2StreamSuccess",
            command: "http2",
            rust_types: &[
                "crate::commands::analyze::http2::output::Connection",
                "crate::commands::analyze::http2::output::Issue",
                "crate::commands::analyze::http2::output::Message",
                "crate::commands::analyze::http2::output::Report",
                "crate::commands::analyze::http2::output::frame::Frame",
                "crate::commands::offline_analysis::output::reassembly::Event",
            ],
            events: &[
                "complete",
                "http2_connection",
                "http2_frame",
                "http2_issue",
                "http2_message",
                "ip_datagram_completed",
                "ip_datagram_incomplete",
                "ip_overlap_resolved",
            ],
            example: "examples/documents/output-http2-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn run_time(&self) -> Option<&dyn crate::command_options::Bounded> {
        Some(&self.limits)
    }

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(
            settings, self,
            [
                max_http2_frames: Count @ Operation,
                max_http2_streams: Count @ Operation,
                max_http2_active_streams: Count @ ActiveState,
                max_http2_frame_bytes: Bytes @ ActiveState,
                max_http2_header_block_bytes: Bytes @ ActiveState,
                max_http2_header_bytes: Bytes @ ActiveState,
                max_http2_headers: Count @ ActiveState,
                max_http2_table_bytes: Bytes @ ActiveState,
                max_http2_continuations: Count @ ActiveState,
                max_http2_pending_settings: Count @ ActiveState,
                max_http2_body_bytes: Bytes @ Operation,
            ]
        );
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
    let mut ports = args.http2_ports.clone();
    ports.extend([80, 8080]);
    let mut collector = Collector::new(application.core(), ports, args.http2_limits())
        .map_err(CliError::classified)?;
    let selector = require_tcp_stream(args.stream.as_ref(), "HTTP/2")?;
    let exporter = args
        .export_objects
        .as_deref()
        .map(|directory| {
            ObjectExporter::new(invocation, directory, Protocol::Http2, Rc::clone(&budget))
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
                        http2_stream_id: Some(chunk.http2_stream_id),
                        request_target: chunk.request_target,
                        content_disposition: chunk.content_disposition,
                    },
                    chunk.bytes,
                )
                .map_err(CliError::into_boundary_error)
        });
    }
    let mut request_meta: HashMap<u64, (Option<String>, Option<String>)> = HashMap::new();
    let (mut frames, mut messages, mut issues, mut connections) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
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
            Event::Frame(frame) => output.emit(
                wire::Frame::try_from(*frame).map_err(CliError::classified)?,
                &mut frames,
                rendering::render_frame,
            ),
            Event::Message(message) => {
                let complete_status = message.status == Status::Complete;
                let kind = message.kind;
                let mut wire_message =
                    wire::Message::try_from(*message).map_err(CliError::classified)?;
                if let Some(exporter) = &exporter {
                    let (method, status, uri) =
                        extract_http2_meta(kind, &wire_message, &mut request_meta);
                    let content_type = wire_message
                        .headers
                        .iter()
                        .find(|header| header.name.eq_ignore_ascii_case("content-type"))
                        .map(|header| header.value.clone());
                    wire_message.exported_object =
                        exporter.borrow_mut().record_message(MessageMeta {
                            message_index: wire_message.index,
                            stream: wire_message.stream,
                            http2_stream_id: Some(wire_message.http2_stream_id),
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
                wire::Issue::try_from(issue).map_err(CliError::classified)?,
                &mut issues,
                rendering::render_issue,
            ),
            Event::Connection(connection) => output.emit(
                wire::Connection::try_from(*connection).map_err(CliError::classified)?,
                &mut connections,
                rendering::render_connection,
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
        Command::Http2,
        complete,
        |complete| wire::Report::from((frames, messages, issues, connections, complete)),
        rendering::render_complete,
    )
}

fn extract_http2_meta(
    kind: MessageKind,
    message: &wire::Message,
    request_meta: &mut HashMap<u64, (Option<String>, Option<String>)>,
) -> (Option<String>, Option<u16>, Option<String>) {
    let header_value = |name: &str| {
        message
            .headers
            .iter()
            .find(|header| header.name == name)
            .map(|header| header.value.clone())
    };
    match kind {
        MessageKind::Request | MessageKind::PushPromise => {
            let (upgrade_method, upgrade_target) =
                match message.upgrade_head.as_ref().map(|head| &head.start) {
                    Some(http1::StartLine::Request { method, target, .. }) => {
                        (Some(method.clone()), Some(target.clone()))
                    }
                    _ => (None, None),
                };
            let method = header_value(":method").or(upgrade_method);
            let uri = header_value(":path").or(upgrade_target);
            request_meta.insert(message.index, (method.clone(), uri.clone()));
            (method, None, uri)
        }
        MessageKind::Response | MessageKind::Informational => {
            let status = header_value(":status").and_then(|value| value.parse::<u16>().ok());
            let paired = message
                .request
                .and_then(|req| request_meta.get(&req))
                .cloned();
            (
                paired.as_ref().and_then(|(m, _)| m.clone()),
                status,
                paired.and_then(|(_, u)| u),
            )
        }
    }
}
