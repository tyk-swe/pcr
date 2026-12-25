// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod arguments;
pub(in crate::commands) mod output;

use std::io::BufWriter;
use std::time::Duration;

use packetcraftr_core::capture_file::{self, DedupOptions, PcapNgOptions};

use self::arguments::Args;
use crate::errors::CliError;
use crate::filtering;
use crate::output::contract::{Command, PublishedType};
use crate::staged_output::StagedFile;
use crate::terminal::write_summary_line;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "dedupSuccess",
            command: "dedup",
            rust_types: &["crate::commands::files::dedup::output::Report"],
            events: &[],
            example: "examples/documents/output-dedup-success.json",
        },
        PublishedType {
            definition: "dedupStreamSuccess",
            command: "dedup",
            rust_types: &["crate::commands::files::dedup::output::Report"],
            events: &["complete"],
            example: "examples/documents/output-dedup-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        self.limits.resources(settings);
    }

    fn run(
        self,
        invocation: &crate::invocation::Invocation,
    ) -> Result<crate::commands::CommandExit, CliError> {
        run(invocation, self).map(|()| crate::commands::CommandExit::SUCCESS)
    }
}

pub(crate) fn run(invocation: &crate::invocation::Invocation, args: Args) -> Result<(), CliError> {
    let capture_limits = args.limits.limits()?;
    let options = DedupOptions {
        window_frames: args.resolved_window_frames(),
        window_duration: args.window_ms.map(Duration::from_millis),
        ignore_bytes: args.ignore_bytes,
        ignore_trailing_bytes: args.ignore_trailing_bytes,
        stream_limits: capture_limits.stream_limits(),
        ..Default::default()
    };
    options.validate().map_err(CliError::classified)?;

    let compiled_filter = if let Some(expression) = &args.filter {
        let registry = args.decode.registry()?;
        let filter = filtering::compile(
            expression,
            &registry,
            filtering::Capabilities::frames_only(),
        )?;
        let decoder = filtering::frame_decoder(
            &registry,
            None,
            capture_limits.reader_bounds().max_frame_bytes,
        )?;
        Some((filter, decoder))
    } else {
        None
    };

    let mut staged = StagedFile::stage(invocation, &args.write)?;
    let mut reader = crate::input::open_capture(
        &invocation.control,
        &invocation.output,
        &args.path,
        capture_limits,
    )?;

    let writer = args
        .compression
        .for_file()
        .writer(BufWriter::with_capacity(64 * 1024, staged.as_file_mut()))?;
    let pcapng_options = PcapNgOptions {
        max_size: capture_limits.reader_bounds().max_frame_bytes,
        max_interfaces: capture_limits.reader_bounds().max_interfaces,
        stream_limits: capture_limits.stream_limits(),
        ..Default::default()
    };

    let (writer, report) = capture_file::dedup(
        &mut reader,
        writer,
        pcapng_options,
        options,
        |number, frame| match &compiled_filter {
            Some((filter, decoder)) => decoder
                .evaluate(number, frame)
                .matches(filter)
                .map_err(|error| filtering::frame_error(number, error).into_boundary_error()),
            None => Ok(true),
        },
    )
    .map_err(CliError::classified)?;

    let _ = writer.finish().map_err(CliError::classified)?;
    staged.sync()?;
    staged.persist()?;

    let report = output::Report::from((args.write.display().to_string(), report));
    crate::commands::offline_analysis::complete_application(
        invocation,
        Command::Dedup,
        report,
        crate::input::truncation_diagnostics(reader.truncation_notice()),
        |report| report,
        |invocation, report| {
            write_summary_line(
                invocation,
                format_args!(
                    "deduplicated {} frames: kept {}, removed {} into {}",
                    report.frames_read, report.frames_kept, report.frames_removed, report.path
                ),
            )
        },
    )
}
