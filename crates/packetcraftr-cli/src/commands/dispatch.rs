// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! The publication deadline ends before error cleanup.

use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::Duration;

use clap::ArgMatches;
use packetcraftr_core::error::{Classification, Kind};

use super::registry::Entry;
use super::{CommandExit, Generate, Spec};
use crate::command_options::Bounded;
use crate::errors::{CANCELLED_EXIT_CODE, CliError};
use crate::invocation::{Invocation, StreamEncoder};
use crate::output;
use crate::output::contract::{Command, Format};
use crate::publication::{emit_json, output_timeout, stdout_stream, write_unattributed_error};
use crate::resources::Preset;
use crate::terminal::{emit_stderr_error, report_structured_error};

#[cfg(test)]
mod tests;

/// The global options and parsed matches a command launches with.
pub(crate) struct Launch<'a> {
    pub(crate) format: output::contract::Format,
    pub(crate) presentation: crate::invocation::Presentation,
    pub(crate) resource_diagnostics: bool,
    pub(crate) resource_preset: Option<Preset>,
    pub(crate) output_timeout_ms: Option<u64>,
    pub(crate) force_binary_stdout: bool,
    pub(crate) matches: &'a ArgMatches,
    pub(crate) definition: &'a clap::Command,
    pub(crate) command_factory: fn() -> clap::Command,
}

impl Launch<'_> {
    pub(super) fn generate(self, entry: Entry, arguments: impl Generate) -> ExitCode {
        self.generate_with(
            entry,
            arguments,
            emit_json,
            |invocation, error, timeout| write_unattributed_error(invocation, None, error, timeout),
            emit_stderr_error,
        )
    }

    fn generate_with(
        self,
        entry: Entry,
        arguments: impl Generate,
        json: impl FnOnce(&Invocation, &output::envelope::Envelope<()>) -> Result<(), CliError>,
        ndjson: impl FnOnce(&Invocation, output::envelope::Error, Duration) -> Result<(), CliError>,
        stderr: impl Fn(&CliError) -> Result<(), CliError>,
    ) -> ExitCode {
        let invocation = crate::invocation::Invocation::new(
            self.format,
            StreamEncoder::unattributed(std::io::stdout()),
            arguments.run_time().map(Bounded::max_duration),
            crate::cancellation::signal().clone(),
            None,
        );
        let result = require_generate_format(entry, self.format)
            .and_then(|()| self.validate_output_options())
            .and_then(|()| crate::cancellation::install())
            .and_then(|()| arguments.generate(&invocation, self.command_factory))
            .and_then(|status| {
                invocation
                    .control
                    .check_cancelled()
                    .map(|()| status)
                    .map_err(CliError::classified)
            });
        generation_exit_with(
            &invocation,
            result,
            output_timeout(self.output_timeout_ms),
            json,
            ndjson,
            stderr,
        )
    }

    pub(super) fn publish<T: Spec>(
        self,
        command: output::contract::Command,
        arguments: T,
    ) -> ExitCode {
        let format = self.format;
        if matches!(
            format,
            output::contract::Format::Raw
                | output::contract::Format::Pcap
                | output::contract::Format::PcapNg
        ) && command.formats().contains(&format)
            && std::io::stdout().is_terminal()
            && !self.force_binary_stdout
        {
            let error = CliError::new(
                Kind::Usage,
                "refusing binary output to a terminal; redirect stdout to a file or pipe, or pass --force-binary-stdout",
            );
            if let Err(write_error) = emit_stderr_error(&error) {
                return ExitCode::from(write_error.exit_code());
            }
            return ExitCode::from(error.exit_code());
        }
        let diagnostics = (self.resource_diagnostics
            && matches!(format, Format::Json | Format::Ndjson))
        .then(|| {
            std::sync::Arc::new(crate::resources::Diagnostics::new(
                crate::resources::collect_settings(
                    self.definition,
                    self.matches,
                    T::OFFLINE,
                    self.resource_preset,
                    self.output_timeout_ms,
                    format,
                    |settings| arguments.resources(settings),
                ),
            ))
        });
        let mut invocation = crate::invocation::Invocation::new(
            format,
            StreamEncoder::new(command, std::io::stdout()),
            arguments.publication_duration(),
            crate::cancellation::signal().clone(),
            diagnostics,
        );
        if format == Format::Ndjson {
            let stream =
                match stdout_stream(&invocation, command, output_timeout(self.output_timeout_ms)) {
                    Ok(stream) => stream,
                    Err(error) => {
                        return stderr_failure(&error, error.exit_code(), emit_stderr_error);
                    }
                };
            invocation = invocation.with_output(stream);
        }
        invocation.output = invocation.output.with_presentation(self.presentation);
        let stream = &invocation.output;
        if let Err(error) = self.validate_output_options() {
            return command_failure(&invocation, command, error);
        }
        if T::CANCELLATION
            && let Err(error) = crate::cancellation::install()
        {
            return command_failure(&invocation, command, error);
        }
        match execute(&invocation, command, arguments) {
            Ok(exit) => {
                if let Err(error) = invocation
                    .control
                    .cancellation
                    .check()
                    .map_err(CliError::classified)
                {
                    return command_failure(&invocation, command, error);
                }
                match require_success_terminal(format, stream) {
                    Ok(()) => ExitCode::from(exit.get()),
                    Err(error) => command_failure(&invocation, command, error),
                }
            }
            Err(error) => command_failure(&invocation, command, error),
        }
    }

    fn validate_output_options(&self) -> Result<(), CliError> {
        if self.resource_diagnostics && !matches!(self.format, Format::Json | Format::Ndjson) {
            return Err(CliError::new(
                Kind::Usage,
                "--resource-diagnostics requires --output json or ndjson",
            ));
        }
        if self.output_timeout_ms.is_some() && self.format != Format::Ndjson {
            return Err(CliError::new(
                Kind::Usage,
                "--output-timeout-ms requires --output ndjson",
            ));
        }
        Ok(())
    }
}

fn execute<T: Spec>(
    invocation: &crate::invocation::Invocation,
    kind: Command,
    arguments: T,
) -> Result<CommandExit, CliError> {
    kind.require_format(invocation.format)?;
    arguments.run(invocation)
}

fn require_success_terminal(
    format: output::contract::Format,
    stream: &StreamEncoder,
) -> Result<(), CliError> {
    if format == output::contract::Format::Ndjson && !stream.is_complete() {
        return Err(CliError::new(
            Kind::Internal,
            "NDJSON command returned without a terminal completion record",
        ));
    }
    Ok(())
}

fn command_failure(
    invocation: &crate::invocation::Invocation,
    command: output::contract::Command,
    error: CliError,
) -> ExitCode {
    command_failure_with(invocation, command, error, emit_json, emit_stderr_error)
}

fn command_failure_with(
    invocation: &crate::invocation::Invocation,
    command: output::contract::Command,
    mut error: CliError,
    json: impl FnOnce(
        &crate::invocation::Invocation,
        &output::envelope::Envelope<()>,
    ) -> Result<(), CliError>,
    stderr: impl Fn(&CliError) -> Result<(), CliError>,
) -> ExitCode {
    let format = invocation.format;
    if is_clean_text_broken_pipe(invocation, &error) {
        return ExitCode::SUCCESS;
    }
    let mut exit_code = failure_exit(invocation, &error);
    let invocation = &invocation.terminal();
    let stream = &invocation.output;
    let open = stream.is_open();
    let incomplete = format == Format::Ndjson && !open && !stream.is_terminal();
    if incomplete {
        let primary = std::mem::replace(
            &mut error.message,
            "NDJSON stream is incomplete; output is unavailable for a terminal record".to_owned(),
        );
        error.causes.insert(0, primary);
        error.classification = packetcraftr_core::error::Classification::new(
            crate::code::IoStdout,
            Kind::Io,
            Some("treat the structured stream as incomplete"),
        );
    }
    let output_failed = incomplete
        || (format == Format::Json
            && invocation.json_attempted()
            && error.classification.code == crate::code::IoStdout);
    if output_failed {
        exit_code = error.exit_code();
    }
    match format {
        Format::Json if !invocation.json_attempted() => report_structured_error(
            error,
            exit_code,
            |error| {
                json(
                    invocation,
                    &invocation.decorate(output::envelope::Envelope::<()>::error(
                        Some(command),
                        error.output_error(),
                    )),
                )
            },
            stderr,
        ),
        Format::Ndjson if open => report_structured_error(
            error,
            exit_code,
            |error| {
                stream
                    .emit_error(error.output_error())
                    .map_err(CliError::from)
            },
            stderr,
        ),
        _ => stderr_failure(&error, exit_code, stderr),
    }
}

fn require_generate_format(entry: Entry, format: Format) -> Result<(), CliError> {
    if entry.formats.contains(&format) {
        return Ok(());
    }
    let supported = entry
        .formats
        .iter()
        .copied()
        .map(Format::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let remediation = if entry.formats == [Format::Text] {
        "choose text output"
    } else {
        "choose one of the formats listed for this command"
    };
    Err(CliError::from_classification(
        Classification::new(crate::code::CliOutputFormat, Kind::Usage, Some(remediation)),
        format!(
            "{} does not support {format} output; choose {supported}",
            entry.path()
        ),
        Vec::new(),
    ))
}

#[cfg(test)]
fn generation_exit(
    invocation: &Invocation,
    result: Result<CommandExit, CliError>,
    timeout: Duration,
    stderr: impl Fn(&CliError) -> Result<(), CliError>,
) -> ExitCode {
    generation_exit_with(
        invocation,
        result,
        timeout,
        emit_json,
        |invocation, error, timeout| write_unattributed_error(invocation, None, error, timeout),
        stderr,
    )
}

fn generation_exit_with(
    invocation: &Invocation,
    result: Result<CommandExit, CliError>,
    timeout: Duration,
    json: impl FnOnce(&Invocation, &output::envelope::Envelope<()>) -> Result<(), CliError>,
    ndjson: impl FnOnce(&Invocation, output::envelope::Error, Duration) -> Result<(), CliError>,
    stderr: impl Fn(&CliError) -> Result<(), CliError>,
) -> ExitCode {
    match result {
        Ok(status) => ExitCode::from(status.get()),
        Err(error) if is_clean_text_broken_pipe(invocation, &error) => ExitCode::SUCCESS,
        Err(error) => {
            let exit_code = failure_exit(invocation, &error);
            let invocation = &invocation.terminal();
            match invocation.format {
                Format::Json => report_structured_error(
                    error,
                    exit_code,
                    |error| {
                        json(
                            invocation,
                            &output::envelope::Envelope::<()>::error(None, error.output_error()),
                        )
                    },
                    stderr,
                ),
                Format::Ndjson => report_structured_error(
                    error,
                    exit_code,
                    |error| ndjson(invocation, error.output_error(), timeout),
                    stderr,
                ),
                _ => stderr_failure(&error, exit_code, stderr),
            }
        }
    }
}

fn is_clean_text_broken_pipe(invocation: &Invocation, error: &CliError) -> bool {
    invocation.format == Format::Text
        && !invocation.control.cancellation.is_cancelled()
        && error.is_broken_pipe()
}

fn failure_exit(invocation: &Invocation, error: &CliError) -> u8 {
    if invocation.control.cancellation.is_cancelled() {
        CANCELLED_EXIT_CODE
    } else {
        error.exit_code()
    }
}

fn stderr_failure(
    error: &CliError,
    exit_code: u8,
    stderr: impl FnOnce(&CliError) -> Result<(), CliError>,
) -> ExitCode {
    match stderr(error) {
        Ok(()) => ExitCode::from(exit_code),
        Err(write_error) => ExitCode::from(write_error.exit_code()),
    }
}
