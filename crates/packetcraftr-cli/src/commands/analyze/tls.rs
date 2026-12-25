// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod output;
use crate::output::contract::Format;

use packetcraftr_core::error::Kind;

pub(in crate::commands) mod arguments;
mod rendering;

use packetcraftr_core::analysis;

use self::arguments::Args;
use crate::commands::offline_analysis::prepare;
use crate::errors::CliError;

use analysis::StreamTransport;
use analysis::tls::{Collector, Limits as TlsLimits, Selector, SniPattern, Status};
use rendering::State;

use crate::output::contract::PublishedType;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "tlsSuccess",
            command: "tls",
            rust_types: &["crate::commands::analyze::tls::output::Report"],
            events: &[],
            example: "examples/documents/output-tls-success.json",
        },
        PublishedType {
            definition: "tlsStreamSuccess",
            command: "tls",
            rust_types: &[
                "crate::commands::offline_analysis::output::reassembly::Event",
                "crate::commands::analyze::tls::output::Event",
            ],
            events: &[
                "complete",
                "ip_datagram_completed",
                "ip_datagram_incomplete",
                "ip_overlap_resolved",
                "session",
            ],
            example: "examples/documents/output-tls-alert-event.json",
        },
    ];
    const OFFLINE: bool = true;

    fn run_time(&self) -> Option<&dyn crate::command_options::Bounded> {
        Some(&self.limits)
    }

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(settings, self, [
            max_tls_buffer_bytes: Bytes @ ActiveState preset(4194304, 33554432),
            max_tls_sessions: Count @ ActiveState preset(128, 2048),
            max_output_sessions: Count @ ResultRetention,
        ]);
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

pub(super) fn run(
    invocation: &crate::invocation::Invocation,
    arguments: Args,
) -> Result<(), CliError> {
    let format = invocation.format;
    let stream = &invocation.output;
    let selected_stream = arguments
        .stream
        .as_ref()
        .map(tcp_stream_index)
        .transpose()?;
    let selector = Selector {
        sni: arguments.sni.as_deref().map(sni_pattern).transpose()?,
        server_port: arguments.server_port,
        statuses: arguments
            .statuses
            .iter()
            .copied()
            .map(Status::from)
            .collect(),
    };
    let tls_limits = TlsLimits {
        max_sessions: arguments.max_tls_sessions,
        max_buffered_bytes: arguments.max_tls_buffer_bytes,
    };
    let mut collector = Collector::new(tls_limits).map_err(CliError::classified)?;
    if let Some(keylog_path) = arguments.keylog.as_deref() {
        let bytes = crate::commands::offline_analysis::read_keylog_bytes(
            invocation,
            keylog_path,
            64 * 1024 * 1024,
        )?;
        collector.append_keylog(&bytes, true);
    }

    let prepared = prepare(
        arguments.limits,
        arguments.filter.as_deref(),
        &arguments.decode,
    )?;
    let session = prepared.session(
        invocation,
        collector,
        selected_stream.map(|index| analysis::StreamRef {
            transport: StreamTransport::Tcp,
            index,
        }),
    );
    let mut reader = prepared.open(invocation, &arguments.path)?;

    let mut state = State::new(arguments.max_output_sessions);
    let outcome = session
        .run(
            &mut reader,
            crate::commands::offline_analysis::ip_event_sink(format, stream),
            |event| {
                if selector.matches(&event.session) {
                    rendering::render_session(
                        invocation,
                        format,
                        event.session,
                        &mut state,
                        stream,
                    )
                    .map_err(CliError::into_boundary_error)?;
                }
                Ok(())
            },
        )
        .map_err(CliError::classified)?;

    let truncation = reader.truncation_notice();
    if let Some(index) = selected_stream
        && outcome.selected_absent()
        && truncation.is_none()
    {
        return Err(CliError::stream_not_present(format!(
            "--stream tcp:{index} is not present"
        )));
    }

    let (selected, omitted) = state.counts();
    let summary = output::Summary::from((outcome.summary, &outcome.run, selected, omitted));
    let diagnostics = crate::input::truncation_diagnostics(truncation);
    match format {
        Format::Text => {
            rendering::render_text(invocation, &state, &summary, &prepared.registry)?;
            crate::input::emit_truncation_warning_stderr(truncation)
        }
        Format::Json => rendering::render_aggregate(invocation, state, summary, diagnostics),
        Format::Ndjson => rendering::render_stream(summary, stream, diagnostics),
        other => other.unreachable(),
    }
}

fn sni_pattern(pattern: &str) -> Result<SniPattern, CliError> {
    pattern.parse().map_err(|error: analysis::Error| {
        CliError::wrapping(
            Kind::Usage,
            format!(
                "invalid --sni '{pattern}': '*' is supported only at the start, \
                 the end, or both"
            ),
            &error,
        )
    })
}

fn tcp_stream_index(
    selector: &crate::command_options::Selector<analysis::StreamRef>,
) -> Result<u64, CliError> {
    let selected = selector.get()?;
    match selected.transport {
        StreamTransport::Tcp => Ok(selected.index),
        StreamTransport::Udp => Err(CliError::new(
            Kind::Usage,
            format!(
                "invalid --stream '{}': TLS sessions are assembled from TCP streams only; \
                 UDP port 443 is QUIC, which this command does not read",
                selector.text()
            ),
        )),
    }
}
