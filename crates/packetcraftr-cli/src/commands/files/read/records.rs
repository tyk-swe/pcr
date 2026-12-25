// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::output::envelope::Published;
use std::io::Read;

use packetcraftr_core as core;
use packetcraftr_core::capture_file as capture;
use packetcraftr_core::capture_file::Reader;

use super::rendering::render_record;
use super::selection::{Decoding, Selection, account_frame};
use crate::command_options::OfflineCaptureLimits;
use crate::commands::increment_counter;
use crate::errors::CliError;
use crate::filtering;
use crate::invocation::StreamEncoder;
use crate::output::contract::Format;
use crate::output::frame::Record;
use crate::packet_text::FieldTree;

pub(super) fn run(
    invocation: &crate::invocation::Invocation,
    reader: &mut Reader<impl Read>,
    limits: OfflineCaptureLimits,
    selection: Selection<'_>,
    format: Format,
    stream: &StreamEncoder,
    mut tree: Option<&mut FieldTree>,
) -> Result<(), CliError> {
    let mut budget = capture::Budget::new(limits.stream_limits()).map_err(CliError::classified)?;
    let mut frames_matched = 0;
    while let Some(frame) = reader.next_frame().map_err(CliError::classified)? {
        let source_frame = account_frame(invocation, &mut budget, &frame)?;
        if !selection.keeps(source_frame, &frame) {
            continue;
        }
        let Some(record) = convert_frame(frame, source_frame, selection.decoding)? else {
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
            Vec::new(),
        ))?;
    }
    Ok(())
}

fn convert_frame(
    frame: core::frame::Frame,
    source_frame: u64,
    decoding: Option<&Decoding>,
) -> Result<Option<Record>, CliError> {
    let Some(decoding) = decoding.filter(|decoding| decoding.publish_layers) else {
        if let Some(decoding) = decoding
            && !decoding
                .frames
                .keep(source_frame, &frame)
                .map_err(|error| filtering::frame_error(source_frame, error))?
        {
            return Ok(None);
        }
        return Record::try_from((source_frame, frame))
            .map(Some)
            .map_err(CliError::classified);
    };
    let Some(decoded) = decoding
        .frames
        .decode_selected(source_frame, &frame)
        .map_err(|error| filtering::frame_error(source_frame, error))?
    else {
        return Ok(None);
    };
    Record::try_from((source_frame, frame, &decoded))
        .map(Some)
        .map_err(CliError::classified)
}
