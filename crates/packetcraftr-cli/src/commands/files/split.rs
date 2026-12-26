// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod arguments;
pub(in crate::commands) mod output;
mod staging;

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use packetcraftr_core::{
    capture_file::{self, SplitOptions, compression},
    error::Kind,
};

use self::arguments::Args;
use self::staging::SplitStaging;
use crate::errors::CliError;
use crate::output::contract::{Command, PublishedType};
use crate::terminal::{write_stdout_line, write_summary_line};

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "splitSuccess",
            command: "split",
            rust_types: &["crate::commands::files::split::output::Report"],
            events: &[],
            example: "examples/documents/output-split-success.json",
        },
        PublishedType {
            definition: "splitStreamSuccess",
            command: "split",
            rust_types: &["crate::commands::files::split::output::Report"],
            events: &["complete"],
            example: "examples/documents/output-split-complete.json",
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

struct StagedChunkWriter {
    name: OsString,
    output: compression::Output<BufWriter<File>>,
}

impl Write for StagedChunkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn slot_path(base: &Path, slot: usize) -> Result<PathBuf, CliError> {
    let mut name = base
        .file_stem()
        .ok_or_else(|| CliError::new(Kind::Usage, "split output requires a file name"))?
        .to_os_string();
    name.push(format!(".{:06}", slot + 1));
    if let Some(extension) = base.extension() {
        name.push(".");
        name.push(extension);
    }
    Ok(parent_dir(base).join(name))
}

pub(crate) fn run(invocation: &crate::invocation::Invocation, args: Args) -> Result<(), CliError> {
    let capture_limits = args.limits.limits()?;
    let options = SplitOptions {
        max_packets: args.packets,
        max_bytes: args.bytes,
        interval: args.interval_ms.map(Duration::from_millis),
        max_files: args
            .max_files
            .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX)),
        max_frame_bytes: capture_limits.reader_bounds().max_frame_bytes,
        max_interfaces: capture_limits.reader_bounds().max_interfaces,
        stream_limits: capture_limits.stream_limits(),
    };
    options.validate().map_err(CliError::classified)?;

    let first_path = slot_path(&args.write, 0)?;
    if first_path
        .try_exists()
        .map_err(|source| CliError::caused(Kind::Io, &source))?
    {
        return Err(CliError::new(
            Kind::Io,
            format!("output destination {} already exists", first_path.display()),
        ));
    }
    let staging = std::cell::RefCell::new(SplitStaging::open(parent_dir(&args.write))?);
    let mut reader = crate::input::open_capture(
        &invocation.control,
        &invocation.output,
        &args.path,
        capture_limits,
    )?;

    let compression = args.compression.for_file();
    let report = capture_file::split(
        &mut reader,
        options,
        |slot| {
            let path = slot_path(&args.write, slot).map_err(CliError::into_boundary_error)?;
            let name = path
                .file_name()
                .ok_or_else(|| {
                    CliError::new(Kind::Usage, "split output requires a file name")
                        .into_boundary_error()
                })?
                .to_os_string();
            let file = staging
                .borrow_mut()
                .stage_chunk(&name)
                .map_err(CliError::into_boundary_error)?;
            let output = compression
                .writer(BufWriter::with_capacity(64 * 1024, file))
                .map_err(CliError::into_boundary_error)?;
            Ok(StagedChunkWriter { name, output })
        },
        |_slot, writer, _chunk| {
            let buffered = writer
                .output
                .finish()
                .map_err(|error| CliError::classified(error).into_boundary_error())?;
            let file = buffered.into_inner().map_err(|error| {
                CliError::caused(Kind::Io, &error.into_error()).into_boundary_error()
            })?;
            let encoded_bytes = staging
                .borrow_mut()
                .finish_chunk(writer.name, file)
                .map_err(CliError::into_boundary_error)?;
            Ok(Some(encoded_bytes))
        },
    )
    .map_err(CliError::classified)?;

    let chunk_paths = staging.into_inner().publish()?;

    let report = output::Report::from_split(report, chunk_paths);
    crate::commands::offline_analysis::complete_application(
        invocation,
        Command::Split,
        report,
        crate::input::truncation_diagnostics(reader.truncation_notice()),
        |report| report,
        |invocation, report| {
            for file in &report.files {
                write_stdout_line(
                    invocation,
                    format_args!(
                        "chunk={} path={} frames={} capture_bytes={} range={}..={}",
                        file.index,
                        file.path,
                        file.frames,
                        file.capture_bytes,
                        file.first_source_frame,
                        file.last_source_frame
                    ),
                )?;
            }
            write_summary_line(
                invocation,
                format_args!(
                    "split {} frames ({} bytes) into {} files",
                    report.frames_written,
                    report.captured_bytes_written,
                    report.files.len()
                ),
            )
        },
    )
}
