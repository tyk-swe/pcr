// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::output::contract::Format;
use crate::output::envelope::Published;

use packetcraftr_core::analysis;

use crate::output;

use crate::commands::retained::{Retained, omitted_diagnostic};
use crate::errors::CliError;
use crate::invocation::StreamEncoder;
use crate::publication::emit_published;
use crate::terminal::write_stdout_line;

pub(super) struct State {
    selected: analysis::expert::Summary,
    retained: Retained<super::output::Finding>,
}

impl State {
    /// `max_findings` bounds only the aggregate JSON document.
    pub(super) fn new(max_findings: usize) -> Self {
        Self {
            selected: analysis::expert::Summary::default(),
            retained: Retained::new(max_findings),
        }
    }

    pub(super) fn count(&mut self, finding: &analysis::expert::Finding) {
        self.selected.record(finding);
    }
}

pub(super) fn render_record(
    invocation: &crate::invocation::Invocation,
    format: Format,
    finding: super::output::Finding,
    state: &mut State,
    stream: &StreamEncoder,
) -> Result<(), CliError> {
    match format {
        Format::Text => match (finding.transport, finding.stream) {
            (Some(transport), Some(stream)) => write_stdout_line(
                invocation,
                format_args!(
                    "#{} {} {} ({} stream {stream}): {}",
                    finding.frame,
                    finding.severity.as_str(),
                    finding.code,
                    transport.as_str(),
                    finding.message
                ),
            ),
            _ => write_stdout_line(
                invocation,
                format_args!(
                    "#{} {} {}: {}",
                    finding.frame,
                    finding.severity.as_str(),
                    finding.code,
                    finding.message
                ),
            ),
        },
        Format::Json => {
            state.retained.push(|| finding);
            Ok(())
        }
        Format::Ndjson => Ok(stream.emit_published(Published::new(finding, Vec::new()))?),
        other => other.unreachable(),
    }
}

pub(super) fn render_text(
    invocation: &crate::invocation::Invocation,
    summary: &analysis::Summary,
    state: &State,
) -> Result<(), CliError> {
    crate::commands::offline_analysis::render_clock(invocation, &summary.clock)?;
    let selected = &state.selected;
    for (code, findings) in &selected.codes {
        write_stdout_line(invocation, format_args!("code={code} findings={findings}"))?;
    }
    write_stdout_line(
        invocation,
        format_args!(
            "found {} finding(s) ({} error(s), {} warning(s), {} note(s)) in {} of {} frame(s)",
            selected.findings,
            selected.errors,
            selected.warnings,
            selected.notes,
            summary.frames_matched,
            summary.frames_read,
        ),
    )
}

pub(super) fn render_aggregate(
    invocation: &crate::invocation::Invocation,
    summary: &analysis::Summary,
    state: State,
    extra_diagnostics: Vec<packetcraftr_core::diagnostic::Diagnostic>,
) -> Result<(), CliError> {
    let mut diagnostics = omitted_diagnostic(
        "expert.findings_omitted",
        "finding(s)",
        state.retained.omitted(),
        "--max-frames",
    );
    diagnostics.extend(extra_diagnostics);
    emit_published(
        invocation,
        output::contract::Command::Expert,
        Published::new(result(summary, state), diagnostics),
    )
}

pub(super) fn render_stream(
    summary: &analysis::Summary,
    state: State,
    stream: &StreamEncoder,
    diagnostics: Vec<packetcraftr_core::diagnostic::Diagnostic>,
) -> Result<(), CliError> {
    Ok(stream.complete_published(Published::new(result(summary, state), diagnostics))?)
}

fn result(summary: &analysis::Summary, state: State) -> super::output::Report {
    let State {
        mut selected,
        retained,
    } = state;
    selected.clock = summary.clock.clone();
    super::output::Report::from((
        selected,
        summary.frames_read,
        summary.frames_matched,
        retained.into_items(),
        &summary.ip_reassembly,
    ))
}
