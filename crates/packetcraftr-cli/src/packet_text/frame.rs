// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;

use packetcraftr_core::document;
use packetcraftr_core::frame::LinkType;

use super::dns::render_dns_records;
use super::field_tree::FieldTree;
use super::summary::summarize_packet;
use crate::command_options::link_type;
use crate::errors::CliError;
use crate::invocation::{Invocation, Presentation};
use crate::output::frame::{Captured, SourceFrame, Stack};
use crate::terminal::{render_diagnostics_text, write_details, write_hex_dump, write_stdout_line};

pub(crate) enum Layers<'a> {
    /// Every field as a tree, with the frame bytes rendered as a hex dump.
    Tree(&'a mut FieldTree),
    /// DNS records, and with verbose presentation the frame bytes and decoded fields.
    Fields(Presentation),
}

impl<'a> Layers<'a> {
    pub(crate) fn new(tree: Option<&'a mut FieldTree>, presentation: Presentation) -> Self {
        tree.map_or(Self::Fields(presentation), Self::Tree)
    }

    const fn shows_bytes(&self) -> bool {
        match self {
            Self::Tree(_) => true,
            Self::Fields(presentation) => presentation.verbose,
        }
    }
}

pub(crate) fn render_frame(
    invocation: &Invocation,
    source_frame: SourceFrame,
    frame: &Captured,
    decoded: Option<&Stack>,
    layers: Layers<'_>,
) -> Result<(), CliError> {
    let Some(decoded) = decoded else {
        write_stdout_line(
            invocation,
            format_args!("{source_frame}: {}", FrameHeader(frame)),
        )?;
        return if layers.shows_bytes() {
            write_hex_dump(invocation, frame.bytes(), "  ")
        } else {
            Ok(())
        };
    };
    let protocols = decoded
        .packet
        .layers
        .iter()
        .map(|layer| layer.protocol.as_str())
        .collect::<Vec<_>>()
        .join("/");
    let summary = summarize_packet(&decoded.packet);
    if summary.is_empty() {
        write_stdout_line(
            invocation,
            format_args!("{source_frame}: {} layers={protocols}", FrameHeader(frame)),
        )?;
    } else {
        write_stdout_line(
            invocation,
            format_args!(
                "{source_frame}: {} layers={protocols} {summary}",
                FrameHeader(frame)
            ),
        )?;
    }
    if layers.shows_bytes() {
        write_hex_dump(invocation, frame.bytes(), "  ")?;
    }
    match layers {
        Layers::Tree(tree) => {
            tree.render_layers(invocation, &decoded.packet, |index, protocol| {
                format!("{source_frame}: {index}: {protocol}")
            })?;
        }
        Layers::Fields(presentation) => render_fields(invocation, &decoded.packet, presentation)?,
    }
    if decoded.diagnostics.is_empty() {
        return Ok(());
    }
    write_stdout_line(invocation, format_args!("{source_frame}: diagnostics:"))?;
    render_diagnostics_text(invocation, &decoded.diagnostics)
}

pub(crate) fn render_fields(
    invocation: &Invocation,
    packet: &document::Packet,
    presentation: Presentation,
) -> Result<(), CliError> {
    render_dns_records(invocation, packet)?;
    write_details(invocation, presentation, "Decoded fields", packet)
}

pub(crate) fn render_undecoded<'a>(
    invocation: &Invocation,
    rows: impl IntoIterator<Item = (Option<String>, &'a Captured)>,
) -> Result<(), CliError> {
    for (label, frame) in rows {
        match label {
            Some(label) => {
                write_captured_frame(invocation, format_args!("undecoded {label} "), frame, "  ")?;
            }
            None => write_captured_frame(invocation, format_args!("undecoded "), frame, "  ")?,
        }
    }
    Ok(())
}

pub(crate) fn write_captured_frame(
    invocation: &Invocation,
    prefix: fmt::Arguments<'_>,
    frame: &Captured,
    indent: &str,
) -> Result<(), CliError> {
    write_stdout_line(invocation, format_args!("{prefix}{}", FrameHeader(frame)))?;
    write_hex_dump(invocation, frame.bytes(), indent)
}

struct FrameHeader<'a>(&'a Captured);

impl fmt::Display for FrameHeader<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let frame = self.0;
        if let Some(timestamp) = frame.timestamp {
            write!(formatter, "{timestamp} ")?;
        }
        match link_type::display_name(LinkType(frame.link_type)) {
            Some(name) => write!(formatter, "dlt={name}")?,
            None => write!(formatter, "dlt={}", frame.link_type)?,
        }
        write!(
            formatter,
            " caplen={} wirelen={}",
            frame.captured_length, frame.original_length
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use packetcraftr_core::frame::Frame;

    use super::*;

    #[test]
    fn frame_header_formats_timestamp_and_link_type_name() {
        let frame = Frame::new(
            Some(UNIX_EPOCH + Duration::new(123, 456_789_000)),
            LinkType::IPV4,
            vec![0x45, 0x00],
        )
        .unwrap();
        let captured = Captured::try_from(frame).unwrap();
        assert_eq!(
            FrameHeader(&captured).to_string(),
            "123.456789000 dlt=ipv4 caplen=2 wirelen=2"
        );
    }

    #[test]
    fn frame_header_omits_missing_timestamp_and_falls_back_to_numeric_dlt() {
        let frame = Frame::new(None, LinkType(999), vec![0x01, 0x02, 0x03]).unwrap();
        let captured = Captured::try_from(frame).unwrap();
        assert_eq!(
            FrameHeader(&captured).to_string(),
            "dlt=999 caplen=3 wirelen=3"
        );
    }
}
