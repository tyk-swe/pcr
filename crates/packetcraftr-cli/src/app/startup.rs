// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::process::ExitCode;

use clap::CommandFactory;
use packetcraftr_core::error::Kind;

use super::cli::{self, Context, MachineFormat, Parsed};
use crate::commands::Launch;
use crate::errors::{CliError, exit_code_for};
use crate::output;
use crate::publication::{emit_json, output_timeout, write_unattributed_error};
use crate::terminal::{
    emit_stderr_document, emit_stderr_error, emit_stdout_document, report_structured_error,
    terminal_document,
};

/// Unoptimized builds of the clap command tree use nearly all of the default
/// 1 MiB Windows main thread stack, so the CLI runs on a thread with an explicit
/// stack instead.
const CLI_STACK_BYTES: usize = 8 * 1024 * 1024;

pub fn run() -> ExitCode {
    std::thread::Builder::new()
        .name("main".to_owned())
        .stack_size(CLI_STACK_BYTES)
        .spawn(run_cli)
        .map_or_else(
            |_| run_cli(),
            |cli| {
                cli.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            },
        )
}

fn run_cli() -> ExitCode {
    let arguments = std::env::args_os().collect::<Vec<_>>();
    let context = cli::error_context(&arguments);
    context.color.write_global();
    let parsed = match cli::parse_from(arguments) {
        Ok(parsed) => parsed,
        Err(error) => return parse_error_exit(&context, &error),
    };
    parsed.cli.color.write_global();
    launch(parsed)
}

fn launch(parsed: Parsed) -> ExitCode {
    let Parsed {
        cli,
        matches,
        definition,
    } = parsed;
    cli.command.start(Launch {
        format: cli.format,
        presentation: crate::invocation::Presentation {
            verbose: cli.verbose,
        },
        resource_diagnostics: cli.resource_diagnostics,
        resource_preset: cli.resource_preset,
        output_timeout_ms: cli.output_timeout_ms,
        force_binary_stdout: cli.force_binary_stdout,
        matches: &matches,
        definition: &definition,
        command_factory: cli::Cli::command,
    })
}

fn parse_error_exit(context: &Context, error: &clap::Error) -> ExitCode {
    let stream = match context.command {
        Some(command) => crate::invocation::StreamEncoder::new(command, std::io::stdout()),
        None => crate::invocation::StreamEncoder::unattributed(std::io::stdout()),
    };
    let invocation = &crate::invocation::Invocation::new(
        crate::output::contract::Format::Text,
        stream,
        None,
        Default::default(),
        None,
    );
    let code = u8::try_from(error.exit_code()).unwrap_or(exit_code_for(Kind::Internal));
    let raw_message = error.to_string();
    let message = terminal_document(&raw_message);
    if error.use_stderr()
        && let Some(format) = context.format
    {
        // clap exits 2 for usage errors; anything else is unexpected.
        // The process exit code stays clap's either way.
        let kind = if code == 2 {
            Kind::Usage
        } else {
            Kind::Internal
        };
        let error = CliError::new(kind, message);
        return report_structured_error(
            error,
            code,
            |error| match format {
                MachineFormat::Json => emit_json(
                    invocation,
                    &output::envelope::Envelope::<()>::error(context.command, error.output_error()),
                ),
                MachineFormat::Ndjson => write_unattributed_error(
                    invocation,
                    context.command,
                    error.output_error(),
                    output_timeout(None),
                ),
            },
            emit_stderr_error,
        );
    }
    let emitted = if error.use_stderr() {
        emit_stderr_document(&raw_message)
    } else {
        emit_stdout_document(invocation, &raw_message)
    };
    match emitted {
        Ok(()) => ExitCode::from(code),
        Err(write_error) if !error.use_stderr() && write_error.is_broken_pipe() => {
            ExitCode::from(code)
        }
        Err(_) => ExitCode::from(exit_code_for(Kind::Io)),
    }
}
