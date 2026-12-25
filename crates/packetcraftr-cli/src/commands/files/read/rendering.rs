// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use packetcraftr_core::decode::DecodedPacket;

use crate::output::contract::Format;
use crate::output::envelope::Published;
use crate::output::frame::{BorrowedRecord, BorrowedStack, Captured, SourceFrame};

use crate::errors::CliError;
use crate::invocation::StreamEncoder;
use crate::packet_text::{FieldTree, Layers, render_frame};
use crate::publication::write_hex_line;

pub(super) struct SelectedFrame<'a> {
    pub(super) source_frame: SourceFrame,
    pub(super) frame: Captured,
    pub(super) decoded: Option<&'a DecodedPacket>,
}

impl<'a> SelectedFrame<'a> {
    pub(super) fn new(
        source_frame: u64,
        frame: packetcraftr_core::frame::Frame,
        decoded: Option<&'a DecodedPacket>,
    ) -> Result<Self, CliError> {
        Ok(Self {
            source_frame: source_frame.try_into().map_err(CliError::classified)?,
            frame: frame.try_into().map_err(CliError::classified)?,
            decoded,
        })
    }
}

pub(super) fn render_record(
    invocation: &crate::invocation::Invocation,
    selected: SelectedFrame<'_>,
    format: Format,
    stream: &StreamEncoder,
    tree: Option<&mut FieldTree>,
) -> Result<(), CliError> {
    let SelectedFrame {
        source_frame,
        frame,
        decoded,
    } = selected;
    match format {
        Format::Text => render_frame(
            invocation,
            source_frame,
            &frame,
            decoded,
            Layers::new(tree, stream.presentation()),
        ),
        Format::Hex => write_hex_line(frame.bytes()),
        Format::Ndjson => {
            let record = BorrowedRecord {
                source_frame,
                frame,
                decoded: decoded.map(BorrowedStack::from),
            };
            Ok(stream.emit_published(Published::new(
                super::output::Event::from(record),
                Vec::new(),
            ))?)
        }
        Format::Json | Format::Csv | Format::Pcap | Format::PcapNg => Err(CliError::new(
            packetcraftr_core::error::Kind::Internal,
            "capture-file output returned before frame rendering",
        )),
        other => other.unreachable(),
    }
}
