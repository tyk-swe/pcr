// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;

use packetcraftr_core::decode::DecodedPacket;
use packetcraftr_core::document::BorrowedPacket;
use packetcraftr_core::frame::LinkType;
use packetcraftr_core::packet::Packet;

use super::dns::render_dns_records;
use super::field_tree::FieldTree;
use super::summary::summarize_packet;
use crate::command_options::link_type;
use crate::errors::CliError;
use crate::invocation::{Invocation, Presentation};
use crate::output::frame::{Captured, SourceFrame};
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
    decoded: Option<&DecodedPacket>,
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
    let protocols = ProtocolStack(&decoded.packet);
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
    packet: &Packet,
    presentation: Presentation,
) -> Result<(), CliError> {
    render_dns_records(invocation, packet)?;
    if !presentation.verbose {
        return Ok(());
    }
    write_details(
        invocation,
        presentation,
        "Decoded fields",
        &BorrowedPacket::new(packet),
    )
}

struct ProtocolStack<'a>(&'a Packet);

impl fmt::Display for ProtocolStack<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, layer) in self.0.iter().enumerate() {
            if index != 0 {
                formatter.write_str("/")?;
            }
            formatter.write_str(layer.protocol_id().as_str())?;
        }
        Ok(())
    }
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
    use std::io;
    use std::net::Ipv4Addr;
    use std::time::{Duration, UNIX_EPOCH};

    use bytes::Bytes;
    use packetcraftr_core::budget::Cancellation;
    use packetcraftr_core::decode::DecodedPacket;
    use packetcraftr_core::field;
    use packetcraftr_core::frame::{Frame, LinkType};
    use packetcraftr_core::layer::{FieldMapSink, FieldSchema, FieldSinkError, Id, Layer, Schema};
    use packetcraftr_core::layout::PacketLayout;
    use packetcraftr_core::packet::Packet;
    use packetcraftr_core::protocol::application::dns::{Dns, Question, Record, RecordValue};

    use super::{FrameHeader, Layers, render_frame};
    use crate::invocation::{Invocation, Presentation};
    use crate::output::contract::{Command, Format};
    use crate::output::frame::{Captured, SourceFrame};
    use crate::output::stream::StreamEncoder;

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

    #[derive(Clone, Debug)]
    struct UnreflectedLayer;

    impl Layer for UnreflectedLayer {
        fn schema(&self) -> &'static Schema {
            static FIELDS: [FieldSchema; 1] = [FieldSchema {
                name: "forbidden",
                aliases: &[],
                kind: field::Kind::Unsigned,
                derived: false,
                required: false,
                description: "must not be reflected in default text mode",
                children: &[],
            }];
            static SCHEMA: Schema = Schema {
                protocol: Id::new("unreflected_test"),
                name: "UnreflectedTest",
                fields: &FIELDS,
            };
            &SCHEMA
        }

        fn clone_box(&self) -> Box<dyn Layer> {
            Box::new(self.clone())
        }

        fn field_by_index(&self, _index: usize) -> Option<field::Value> {
            panic!("default dissected text rendering must not reflect non-DNS fields");
        }

        fn set_field_by_index(
            &mut self,
            _index: usize,
            _value: field::Value,
        ) -> Result<(), field::Error> {
            Ok(())
        }

        fn serialize_field_entry(
            &self,
            _index: usize,
            _name: &'static str,
            _map: &mut dyn FieldMapSink,
        ) -> Result<(), FieldSinkError> {
            panic!("default dissected text rendering must not serialize non-DNS fields");
        }
    }

    #[test]
    fn default_dissected_text_skips_document_construction_and_non_dns_reflection() {
        let mut packet = Packet::default();
        packet.push(UnreflectedLayer);
        let mut dns = Dns::default();
        dns.questions = vec![Question {
            name: "example.com.".parse().unwrap(),
            query_type: 1,
            class: 1,
        }];
        dns.answers = vec![Record {
            owner: "example.com.".parse().unwrap(),
            class: 1,
            ttl: 60,
            value: RecordValue::A(Ipv4Addr::new(192, 0, 2, 1)),
        }];
        packet.push(dns);
        let frame =
            Frame::new(None, LinkType::ETHERNET, Bytes::from_static(&[1, 2, 3, 4])).unwrap();
        let captured = Captured::try_from(frame.clone()).unwrap();
        let decoded = DecodedPacket {
            frame,
            packet,
            layout: PacketLayout::default(),
            diagnostics: Vec::new(),
        };
        let invocation = Invocation::new(
            Format::Text,
            StreamEncoder::new(Command::Read, io::sink()).into(),
            None,
            Cancellation::default(),
            None,
        )
        .with_stdout_batch();

        render_frame(
            &invocation,
            SourceFrame::try_from(1).unwrap(),
            &captured,
            Some(&decoded),
            Layers::Fields(Presentation { verbose: false }),
        )
        .unwrap();

        let output = String::from_utf8(invocation.stdout_batch().unwrap().clone()).unwrap();
        assert_eq!(
            output,
            "1: dlt=ethernet caplen=4 wirelen=4 layers=unreflected_test/dns DNS query id=0x0000 q=example.com.\n  dns question: example.com. type=1 class=1\n  dns answer: example.com. type=1 class=1 ttl=60 {address=192.0.2.1,kind=a}\n"
        );
    }
}
