// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use super::limits::MetadataRun;
use super::{Budget, CaptureRecord, Error, Format, Limits, MetadataBlockKind, Reader, RecordKind};
use crate::{error::BoundaryError, frame::Frame};

/// Input and output accounting for a bounded capture selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionReport {
    pub format: Format,
    pub frames_read: u64,
    pub frames_selected: u64,
    pub captured_bytes_read: u64,
    pub captured_bytes_selected: u64,
    pub interfaces: usize,
    /// Copied metadata records, excluding the initial capture header.
    pub metadata_records: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteReport {
    pub format: Format,
    pub frames: u64,
    pub captured_bytes: u64,
    pub interfaces: usize,
    pub metadata_records: u64,
}

/// Every validated source record is copied verbatim, clearing PCAPNG section
/// lengths to unknown when tail recovery is enabled so recovered prefixes remain valid.
pub fn rewrite<R: Read, W: Write>(
    reader: &mut Reader<R>,
    output: W,
    limits: Limits,
) -> Result<(W, RewriteReport), Error> {
    let (output, report) =
        copy_records(reader, output, limits, false, |_, _| Ok::<_, Error>(true))?;
    Ok((
        output,
        RewriteReport {
            format: report.format,
            frames: report.frames_read,
            captured_bytes: report.captured_bytes_read,
            interfaces: report.interfaces,
            metadata_records: report.metadata_records,
        },
    ))
}

/// The predicate receives the original one-based frame number.
pub fn select<R: Read, W: Write, F>(
    reader: &mut Reader<R>,
    output: W,
    limits: Limits,
    mut predicate: F,
) -> Result<(W, SelectionReport), Error>
where
    F: FnMut(u64, &Frame) -> Result<bool, BoundaryError>,
{
    copy_records(reader, output, limits, true, |number, frame| {
        predicate(number, frame).map_err(|source| Error::Predicate { number, source })
    })
}

pub(crate) fn write_copied_header<R: Read, W: Write>(
    reader: &Reader<R>,
    output: &mut W,
    clear_section_lengths: bool,
) -> Result<(), Error> {
    if clear_section_lengths && reader.format() == Format::PcapNg {
        super::pcapng::write_selected_section(output, reader.header().raw())
    } else {
        output.write_all(reader.header().raw()).map_err(Error::from)
    }
}

pub(crate) fn write_copied_record<W: Write>(
    record: &CaptureRecord,
    output: &mut W,
    clear_section_lengths: bool,
) -> Result<(), Error> {
    if clear_section_lengths
        && matches!(
            record.kind,
            RecordKind::Metadata(MetadataBlockKind::Section(_))
        )
    {
        super::pcapng::write_selected_section(output, record.raw_bytes())
    } else {
        output.write_all(record.raw_bytes()).map_err(Error::from)
    }
}

fn copy_records<R: Read, W: Write, E: From<Error>>(
    reader: &mut Reader<R>,
    mut output: W,
    limits: Limits,
    selecting: bool,
    mut predicate: impl FnMut(u64, &Frame) -> Result<bool, E>,
) -> Result<(W, SelectionReport), E> {
    let mut budget = Budget::new(limits)?;
    let mut report = SelectionReport {
        format: reader.format(),
        frames_read: 0,
        frames_selected: 0,
        captured_bytes_read: 0,
        captured_bytes_selected: 0,
        interfaces: 0,
        metadata_records: 0,
    };
    let clear_section_lengths = selecting || reader.allows_tail_recovery();
    write_copied_header(reader, &mut output, clear_section_lengths)?;
    let mut metadata = MetadataRun::default();
    while let Some(record) = reader.next_record()? {
        if let Some(frame) = record.frame.as_ref() {
            budget.charge(frame.captured_length())?;
            (report.frames_read, report.captured_bytes_read) =
                (budget.frames(), budget.captured_bytes());
            if !predicate(report.frames_read, frame)? {
                continue;
            }
            metadata = MetadataRun::default();
            report.frames_selected = report.frames_selected.saturating_add(1);
            report.captured_bytes_selected = report
                .captured_bytes_selected
                .saturating_add(u64::from(frame.captured_length()));
        } else {
            if selecting && report.format == Format::PcapNg {
                metadata = metadata.after(record.raw_bytes().len(), reader.limits())?;
            }
            report.metadata_records = report.metadata_records.saturating_add(1);
        }
        write_copied_record(&record, &mut output, clear_section_lengths)?;
    }
    output.flush().map_err(Error::from)?;
    report.interfaces = reader.interfaces().len();
    Ok((output, report))
}
