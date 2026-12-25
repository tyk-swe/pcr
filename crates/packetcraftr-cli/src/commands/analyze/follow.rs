// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod output;
use crate::output::contract::Format;

use packetcraftr_core::error::Kind;

pub(in crate::commands) mod arguments;
mod rendering;
mod write;

use packetcraftr_core::analysis;

use self::arguments::{Args, Direction};
use crate::commands::offline_analysis::prepare;
use crate::errors::CliError;

use analysis::follow::{Chunk, Collector};
use rendering::State;

use crate::output::contract::PublishedType;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "followSuccess",
            command: "follow",
            rust_types: &["crate::commands::analyze::follow::output::Report"],
            events: &[],
            example: "examples/documents/output-follow-success.json",
        },
        PublishedType {
            definition: "followStreamSuccess",
            command: "follow",
            rust_types: &[
                "crate::commands::analyze::follow::output::Chunk",
                "crate::commands::analyze::follow::output::Report",
                "crate::commands::offline_analysis::output::reassembly::Event",
            ],
            events: &[
                "chunk",
                "complete",
                "ip_datagram_completed",
                "ip_datagram_incomplete",
                "ip_overlap_resolved",
            ],
            example: "examples/documents/output-follow-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn run_time(&self) -> Option<&dyn crate::command_options::Bounded> {
        Some(&self.limits)
    }

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(settings, self, [max_application_output_bytes: Bytes @ ResultRetention preset(8388608, 67108864)]);
        let tcp = !self.stream.text().starts_with("udp:");
        self.limits.resources(
            settings,
            crate::command_options::AnalysisStages::with_tcp(tcp),
        );
        settings.retained_result_items(self.limits.capture.max_frames);
    }

    fn run(
        self,
        invocation: &crate::invocation::Invocation,
    ) -> Result<crate::commands::CommandExit, CliError> {
        run(invocation, self).map(|()| crate::commands::CommandExit::SUCCESS)
    }
}

pub(super) fn run(
    invocation: &crate::invocation::Invocation,
    arguments: Args,
) -> Result<(), CliError> {
    let format = invocation.format;
    let stream = &invocation.output;
    let selector = arguments.stream.get()?;
    if format == Format::Raw && arguments.direction == Direction::Both {
        return Err(CliError::new(
            Kind::Usage,
            "raw output interleaves both directions indistinguishably; \
             choose --direction client or --direction server",
        ));
    }
    let prepared = prepare(
        arguments.limits,
        arguments.filter.as_deref(),
        &arguments.decode,
    )?;
    let max_output_bytes = crate::command_options::OutputBytes::new(
        arguments.max_application_output_bytes,
        "--max-application-output-bytes",
    )?;
    let mut files = arguments
        .write
        .as_deref()
        .map(|directory| {
            write::DirectionFiles::stage(
                invocation,
                directory,
                selector,
                arguments.direction,
                max_output_bytes.get(),
            )
        })
        .transpose()?;
    let mut reader = prepared.open(invocation, &arguments.path)?;
    let keylog =
        crate::commands::offline_analysis::load_keylog(invocation, arguments.keylog.as_deref())?;

    // Indices stay capture-global, so the index stats reports is the index extracted here.
    let session = prepared.session_with_tls(
        invocation,
        Collector::new(selector),
        Some(selector),
        keylog,
        true,
    );
    let direction = arguments.direction;
    let mut state = State::new(prepared.capture_limits.retention_ceiling());
    let mut sink = |chunk: Chunk| -> Result<(), packetcraftr_core::error::BoundaryError> {
        if direction_matches(direction, &chunk) {
            if let Some(files) = files.as_mut() {
                files.write(&chunk).map_err(CliError::into_boundary_error)?;
            }
            rendering::render_record(invocation, format, chunk, &mut state, stream)
                .map_err(CliError::into_boundary_error)?;
        }
        Ok(())
    };
    let pass = session
        .observe(
            &mut reader,
            crate::commands::offline_analysis::ip_event_sink(format, stream),
            &mut sink,
        )
        .map_err(CliError::classified)?;
    let truncation = reader.truncation_notice();
    // Stream indices are assigned before filtering, including frames without payload.
    if pass.selected_absent() && truncation.is_none() {
        return Err(CliError::stream_not_present(format!(
            "--stream {}:{} is not present",
            selector.transport.as_str(),
            selector.index
        )));
    }
    let outcome = pass.finish(&mut sink).map_err(CliError::classified)?;
    let summary = outcome.summary;
    let run_summary = outcome.run;
    let written = files
        .map(write::DirectionFiles::publish)
        .transpose()?
        .unwrap_or_default();

    let diagnostics = crate::input::truncation_diagnostics(truncation);
    match format {
        Format::Text => {
            rendering::render_text(invocation, selector, &summary, &written)?;
            crate::input::emit_truncation_warning_stderr(truncation)
        }
        Format::Json => rendering::render_aggregate(
            invocation,
            selector,
            summary,
            state,
            &run_summary.ip_reassembly,
            written,
            diagnostics,
        ),
        Format::Ndjson => rendering::render_stream(
            selector,
            summary,
            &run_summary.ip_reassembly,
            stream,
            written,
            diagnostics,
        ),
        Format::Hex | Format::Raw => {
            rendering::render_written(&written)?;
            rendering::render_payload_warning(&summary)?;
            crate::input::emit_truncation_warning_stderr(truncation)
        }
        other => other.unreachable(),
    }
}

fn direction_matches(direction: Direction, chunk: &Chunk) -> bool {
    match direction {
        Direction::Both => true,
        Direction::Client => chunk.direction == analysis::follow::PeerDirection::ClientToServer,
        Direction::Server => chunk.direction == analysis::follow::PeerDirection::ServerToClient,
    }
}
