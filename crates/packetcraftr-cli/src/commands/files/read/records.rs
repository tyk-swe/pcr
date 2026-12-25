// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Read;
use std::sync::Arc;

use packetcraftr_core as core;
use packetcraftr_core::capture_file as capture;
use packetcraftr_core::capture_file::Reader;
use packetcraftr_core::filter::{Filter, FrameDecoder};
use packetcraftr_core::registry::Registry;

use super::rendering::render_record;
use super::selection::{Decoding, Selection, account_frame, observation_options};
use crate::command_options::OfflineCaptureLimits;
use crate::commands::increment_counter;
use crate::errors::CliError;
use crate::filtering;
use crate::input::{emit_truncation_warning_stderr, truncation_diagnostics};
use crate::invocation::StreamEncoder;
use crate::output::contract::Format;
use crate::output::envelope::Published;
use crate::output::frame::Record;
use crate::packet_text::FieldTree;

struct StreamDecoding<'a> {
    filter: &'a Filter,
    registry: &'a Arc<Registry>,
    publish_layers: bool,
}

pub(super) fn run(
    invocation: &crate::invocation::Invocation,
    reader: &mut Reader<impl Read>,
    limits: OfflineCaptureLimits,
    selection: Selection<'_>,
    format: Format,
    stream: &StreamEncoder,
    mut tree: Option<&mut FieldTree>,
) -> Result<(), CliError> {
    let frame_decoding = match selection.decoding {
        Some(Decoding::Stream {
            filter,
            registry,
            publish_layers,
        }) => {
            return run_stream(
                invocation,
                reader,
                limits,
                selection,
                StreamDecoding {
                    filter,
                    registry,
                    publish_layers: *publish_layers,
                },
                tree,
            );
        }
        Some(Decoding::Frames {
            frames,
            publish_layers,
        }) => Some((frames, *publish_layers)),
        None => None,
    };
    let mut budget = capture::Budget::new(limits.stream_limits()).map_err(CliError::classified)?;
    let mut frames_matched = 0;
    while let Some(frame) = reader.next_frame().map_err(CliError::classified)? {
        let source_frame = account_frame(invocation, &mut budget, &frame)?;
        if !selection.keeps(source_frame, &frame) {
            continue;
        }
        let Some(record) = convert_frame(frame, source_frame, frame_decoding)? else {
            continue;
        };
        render_record(invocation, record, format, stream, tree.as_deref_mut())?;
        frames_matched = increment_counter(frames_matched, "read matched-frame count")?;
    }
    if format == Format::Text && frames_matched == 0 {
        super::emit_empty_notice(budget.frames())?;
    }
    if format == Format::Ndjson {
        stream.complete_published(Published::new(
            super::output::Event::from(super::output::Totals::from((&budget, frames_matched))),
            truncation_diagnostics(reader.truncation_notice()),
        ))?;
    } else {
        emit_truncation_warning_stderr(reader.truncation_notice())?;
    }
    Ok(())
}

fn run_stream(
    invocation: &crate::invocation::Invocation,
    reader: &mut Reader<impl Read>,
    limits: OfflineCaptureLimits,
    selection: Selection<'_>,
    decoding: StreamDecoding<'_>,
    mut tree: Option<&mut FieldTree>,
) -> Result<(), CliError> {
    let format = invocation.format;
    let stream = &invocation.output;
    let options = observation_options(&invocation.control, selection.bounds, limits);
    let mut frames_matched = 0u64;
    let summary = core::analysis::run_observations(
        reader,
        Arc::clone(decoding.registry),
        &options,
        |record| {
            if !selection.frames.keeps(record.number) {
                return Ok(());
            }
            let context = record.physical_context();
            if !decoding.filter.matches(&context).map_err(|source| {
                filtering::frame_error(record.number, source).into_boundary_error()
            })? {
                return Ok(());
            }
            let output_record = if decoding.publish_layers {
                Record::try_from((record.number, record.decoded.frame.clone(), record.decoded))
            } else {
                Record::try_from((record.number, record.decoded.frame.clone()))
            }
            .map_err(|error| CliError::classified(error).into_boundary_error())?;
            render_record(
                invocation,
                output_record,
                format,
                stream,
                tree.as_deref_mut(),
            )
            .map_err(CliError::into_boundary_error)?;
            frames_matched = increment_counter(frames_matched, "read matched-frame count")
                .map_err(CliError::into_boundary_error)?;
            Ok(())
        },
    )
    .map_err(CliError::classified)?;
    if format == Format::Text && frames_matched == 0 {
        super::emit_empty_notice(summary.frames_read)?;
    }
    if format == Format::Ndjson {
        stream.complete_published(Published::new(
            super::output::Event::from(super::output::Totals {
                frames_read: summary.frames_read,
                frames_matched,
                captured_bytes_read: summary.bytes_read,
            }),
            truncation_diagnostics(reader.truncation_notice()),
        ))?;
    } else {
        emit_truncation_warning_stderr(reader.truncation_notice())?;
    }
    Ok(())
}

fn convert_frame(
    frame: core::frame::Frame,
    source_frame: u64,
    decoding: Option<(&FrameDecoder, bool)>,
) -> Result<Option<Record>, CliError> {
    let Some((frames, true)) = decoding else {
        if let Some((frames, false)) = decoding
            && !frames
                .keep(source_frame, &frame)
                .map_err(|error| filtering::frame_error(source_frame, error))?
        {
            return Ok(None);
        }
        return Record::try_from((source_frame, frame))
            .map(Some)
            .map_err(CliError::classified);
    };
    let Some(decoded) = frames
        .decode_selected(source_frame, &frame)
        .map_err(|error| filtering::frame_error(source_frame, error))?
    else {
        return Ok(None);
    };
    Record::try_from((source_frame, frame, &decoded))
        .map(Some)
        .map_err(CliError::classified)
}
