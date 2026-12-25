// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::time::Duration;

use packetcraftr::runtime::{self, Worker};
use packetcraftr_core::budget::Deadline;

use crate::errors::CliError;

use crate::invocation::StreamEncoder;
use crate::output;
use crate::resources::OUTPUT_TIMEOUT_MS;

/// Per-write ceiling when `--output-timeout-ms` is absent.
const OUTPUT_TIMEOUT: Duration = Duration::from_millis(OUTPUT_TIMEOUT_MS);

pub(crate) fn output_timeout(output_timeout_ms: Option<u64>) -> Duration {
    output_timeout_ms.map_or(OUTPUT_TIMEOUT, Duration::from_millis)
}

pub(crate) fn stdout_stream(
    invocation: &crate::invocation::Invocation,
    command: output::contract::Command,
    timeout: Duration,
) -> Result<StreamEncoder, CliError> {
    let runtime = invocation.output_writer_runtime();
    output::stream::StreamEncoder::new_bounded(command, io::stdout(), &runtime, timeout)
        .map(|stream| StreamEncoder::from(stream).with_terminal_error_timeout(OUTPUT_TIMEOUT))
        .map_err(CliError::classified)
}

pub(crate) fn write_unattributed_error(
    invocation: &crate::invocation::Invocation,
    command: Option<output::contract::Command>,
    error: output::envelope::Error,
    timeout: Duration,
) -> Result<(), CliError> {
    write_unattributed_error_to(invocation, io::stdout(), command, error, timeout)
}

pub(crate) fn write_unattributed_error_to(
    invocation: &crate::invocation::Invocation,
    mut writer: impl io::Write + Send + 'static,
    command: Option<output::contract::Command>,
    error: output::envelope::Error,
    timeout: Duration,
) -> Result<(), CliError> {
    let runtime = invocation.output_writer_runtime();
    let sink = Worker::new_in(&runtime, move |error| {
        output::stream::write_unattributed_error(&mut writer, command, error)
            .map_err(|error| CliError::from(error).into_boundary_error())
    })
    .map_err(CliError::classified)?;
    sink.emit(error, &Deadline::new(timeout))
        .map_err(|source| match source {
            // The callback already reported the classified write failure.
            runtime::Error::Output(source) => CliError::classified(source),
            source => CliError::from(output::stream::EncodeError::Write {
                sequence: 0,
                source: io::Error::other(source),
            }),
        })
}
