// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use packetcraftr_core as core;

use super::arguments::Args;
use crate::errors::CliError;
use crate::field_projection::Projector;
use crate::output::contract::{Command, Format};

pub(super) fn run(invocation: &crate::invocation::Invocation, args: Args) -> Result<(), CliError> {
    let format = invocation.format;
    let limits = args.limits.limits()?;
    let bounds = args.epoch.resolve()?;
    let selection = args.selection.resolve()?;
    let registry = args.decode.registry()?;
    let mut projector = Projector::prepare(
        &args.fields,
        args.max_projection_bytes,
        &registry,
        Command::Read,
        format,
    )?
    .expect("field selection dispatch");
    let filter = args
        .filter
        .as_deref()
        .map(|source| {
            crate::filtering::compile(
                source,
                &registry,
                crate::filtering::Capabilities::stream_capable(),
            )
        })
        .transpose()?;
    let mut reader =
        crate::input::open_capture(&invocation.control, &invocation.output, &args.path, limits)?;
    let batch = matches!(format, Format::Text | Format::Csv) && invocation.output.batches_records();
    let run = |invocation: &crate::invocation::Invocation| {
        let mut frames = 0u64;
        let mut bytes = 0u64;
        if projector.requirements().stream_index
            || filter
                .as_ref()
                .is_some_and(|filter| filter.requirements().stream_index)
        {
            let summary = core::analysis::run_observations(
                &mut reader,
                registry,
                &core::analysis::Options {
                    time_bounds: bounds,
                    cancellation: Some(invocation.control.cancellation.clone()),
                    limits: core::analysis::Limits {
                        max_frames: limits.max_frames(),
                        max_bytes: limits.max_bytes(),
                        max_frame_bytes: limits.reader_bounds().max_frame_bytes,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                |record| {
                    // Selection hides rows only; the analysis still indexes every frame.
                    if !selection.keeps(record.number) {
                        return Ok(());
                    }
                    let context = record.physical_context();
                    let kept = filter
                        .as_ref()
                        .map(|filter| filter.matches(&context))
                        .transpose()
                        .map_err(|source| CliError::classified(source).into_boundary_error())?
                        .unwrap_or(true);
                    if kept {
                        projector
                            .emit(record.number, &context, invocation)
                            .map_err(CliError::into_boundary_error)?;
                    }
                    Ok(())
                },
            )
            .map_err(CliError::classified)?;
            frames = summary.frames_read;
            bytes = summary.bytes_read;
        } else {
            let decoder = core::filter::FrameDecoder::new(
                registry,
                filter,
                limits.reader_bounds().max_frame_bytes,
            )
            .map_err(CliError::classified)?;
            let mut budget = core::capture_file::Budget::new(limits.stream_limits())
                .map_err(CliError::classified)?;
            while let Some(frame) = reader.next_frame().map_err(CliError::classified)? {
                budget
                    .charge(frame.captured_length())
                    .map_err(CliError::classified)?;
                (frames, bytes) = (budget.frames(), budget.captured_bytes());
                if bounds.is_some_and(|bounds| !bounds.contains(frame.timestamp))
                    || !selection.keeps(frames)
                {
                    continue;
                }
                let evaluation = decoder.evaluate(frames, &frame);
                if !evaluation
                    .selected()
                    .map_err(|error| crate::filtering::frame_error(frames, error))?
                {
                    continue;
                }
                projector.emit_frame(frames, &evaluation, invocation)?;
            }
        }
        let emitted = projector.emitted();
        projector.finish_with_diagnostics(
            invocation,
            frames,
            bytes,
            crate::input::truncation_diagnostics(reader.truncation_notice()),
        )?;
        if format == Format::Text && emitted == 0 {
            super::emit_empty_notice(frames)?;
        }
        Ok(())
    };
    if batch {
        return crate::terminal::batched_raw(invocation, run);
    }
    run(invocation)
}
