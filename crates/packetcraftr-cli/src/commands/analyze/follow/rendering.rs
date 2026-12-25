// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::output::envelope::Published;
use std::net::SocketAddr;

use crate::output::contract::Format;

use packetcraftr_core::analysis;

use crate::output;

use crate::commands::retained::{Retained, omitted_diagnostic};
use crate::errors::CliError;
use crate::invocation::StreamEncoder;
use crate::publication::{emit_published, write_raw};
use crate::terminal::{emit_stderr_message, write_stdout_line};

use analysis::StreamRef;
use analysis::follow::{Chunk, Summary};

pub(super) struct State {
    retained: Retained<super::output::Chunk>,
}

impl State {
    /// `max_chunks` bounds only the aggregate JSON document.
    pub(super) const fn new(max_chunks: usize) -> Self {
        Self {
            retained: Retained::new(max_chunks),
        }
    }
}

pub(super) fn render_record(
    invocation: &crate::invocation::Invocation,
    format: Format,
    chunk: Chunk,
    state: &mut State,
    stream: &StreamEncoder,
) -> Result<(), CliError> {
    match format {
        Format::Text => write_stdout_line(
            invocation,
            format_args!(
                "{} #{} generation={} {}",
                direction_marker(&chunk),
                chunk.number,
                chunk.direction_generation,
                chunk.bytes.escape_ascii()
            ),
        ),
        Format::Hex => {
            let rendered = super::output::Chunk::from(chunk.clone());
            write_stdout_line(
                invocation,
                format_args!(
                    "{} #{} generation={} {}",
                    direction_marker(&chunk),
                    rendered.frame,
                    rendered.direction_generation,
                    rendered.bytes_hex
                ),
            )
        }
        Format::Raw => write_raw(&chunk.bytes),
        Format::Json => {
            state.retained.push(|| chunk.into());
            Ok(())
        }
        Format::Ndjson => Ok(stream.emit_published(Published::new(
            super::output::Chunk::from(chunk),
            Vec::new(),
        ))?),
        other => other.unreachable(),
    }
}

pub(super) fn render_written(written: &[super::write::Written]) -> Result<(), CliError> {
    for file in written {
        emit_stderr_message(&format!("wrote {} byte(s) to {}", file.bytes, file.path))?;
    }
    Ok(())
}

pub(super) fn render_text(
    invocation: &crate::invocation::Invocation,
    selector: StreamRef,
    summary: &Summary,
    written: &[super::write::Written],
) -> Result<(), CliError> {
    crate::commands::offline_analysis::render_clock(invocation, &summary.clock)?;
    if let Some(scope) = &summary.scope {
        crate::commands::offline_analysis::render_scope(invocation, scope)?;
    }
    let transport = selector.transport.as_str();
    match &summary.client_flow {
        Some(flow) => write_stdout_line(
            invocation,
            format_args!(
                "followed {transport} stream {}: client {} sent {} byte(s), \
             server {} sent {} byte(s), {} byte(s) undelivered in {} frame(s)",
                selector.index,
                SocketAddr::new(flow.source, flow.source_port),
                summary.client_bytes,
                SocketAddr::new(flow.destination, flow.destination_port),
                summary.server_bytes,
                summary.undelivered_bytes,
                summary.frames,
            ),
        ),
        None => write_stdout_line(
            invocation,
            format_args!("followed {transport} stream {}: no frames", selector.index),
        ),
    }?;
    for file in written {
        write_stdout_line(
            invocation,
            format_args!("wrote {} byte(s) to {}", file.bytes, file.path),
        )?;
    }
    Ok(())
}

pub(super) fn render_aggregate(
    invocation: &crate::invocation::Invocation,
    selector: StreamRef,
    summary: Summary,
    state: State,
    ip_reassembly: &analysis::IpReassemblyReport,
    written: Vec<super::write::Written>,
    extra_diagnostics: Vec<packetcraftr_core::diagnostic::Diagnostic>,
) -> Result<(), CliError> {
    let mut diagnostics = omitted_diagnostic(
        "follow.chunks_omitted",
        "payload chunk(s)",
        state.retained.omitted(),
        "--max-frames",
    );
    diagnostics.extend(extra_diagnostics);
    let report = super::output::Report::try_from((
        selector,
        summary,
        state.retained.into_items(),
        ip_reassembly,
        written
            .into_iter()
            .map(|file| (file.direction, file.path, file.bytes).into())
            .collect(),
    ))
    .map_err(CliError::classified)?;
    emit_published(
        invocation,
        output::contract::Command::Follow,
        Published::new(report, diagnostics),
    )
}

pub(super) fn render_stream(
    selector: StreamRef,
    summary: Summary,
    ip_reassembly: &analysis::IpReassemblyReport,
    stream: &StreamEncoder,
    written: Vec<super::write::Written>,
    diagnostics: Vec<packetcraftr_core::diagnostic::Diagnostic>,
) -> Result<(), CliError> {
    let report = super::output::Report::try_from((
        selector,
        summary,
        Vec::new(),
        ip_reassembly,
        written
            .into_iter()
            .map(|file| (file.direction, file.path, file.bytes).into())
            .collect(),
    ))
    .map_err(CliError::classified)?;
    Ok(stream.complete_published(Published::new(report, diagnostics))?)
}

pub(super) fn render_payload_warning(summary: &Summary) -> Result<(), CliError> {
    if summary.undelivered_bytes == 0 {
        return Ok(());
    }
    crate::terminal::emit_stderr_warning(&format!(
        "{} byte(s) were captured but stranded behind missing segments and are not part of this output",
        summary.undelivered_bytes
    ))
}

fn direction_marker(chunk: &Chunk) -> &'static str {
    match chunk.direction {
        analysis::follow::PeerDirection::ClientToServer => ">",
        analysis::follow::PeerDirection::ServerToClient => "<",
    }
}
