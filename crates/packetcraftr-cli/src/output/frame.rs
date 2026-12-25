// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::num::NonZeroU64;
use std::time::SystemTime;

use bytes::Bytes;
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};

use packetcraftr_core::frame::{Frame, unix_floor};
use packetcraftr_core::{decode::DecodedPacket, layout};

use super::contract::Error;
use super::envelope::{Diagnostic, Severity};
use super::hex::CompactHex;

const NANOS_PER_SECOND: u32 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SourceFrame(NonZeroU64);

impl SourceFrame {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl TryFrom<u64> for SourceFrame {
    type Error = Error;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or(Error::InvalidSourceFrame)
    }
}

impl std::fmt::Display for SourceFrame {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Record {
    pub source_frame: SourceFrame,
    pub frame: Captured,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded: Option<Stack>,
}

impl TryFrom<(u64, Frame)> for Record {
    type Error = Error;

    fn try_from((source_frame, frame): (u64, Frame)) -> Result<Self, Error> {
        Ok(Self {
            source_frame: source_frame.try_into()?,
            frame: frame.try_into()?,
            decoded: None,
        })
    }
}

impl TryFrom<(u64, Frame, &DecodedPacket)> for Record {
    type Error = Error;

    fn try_from(
        (source_frame, frame, decoded): (u64, Frame, &DecodedPacket),
    ) -> Result<Self, Error> {
        Ok(Self {
            source_frame: source_frame.try_into()?,
            frame: frame.try_into()?,
            decoded: Some(Stack::from(decoded)),
        })
    }
}

impl crate::output::stream::StreamRecord for Record {
    fn event_name(&self) -> &'static str {
        "frame"
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct BorrowedRecord<'a> {
    pub source_frame: SourceFrame,
    pub frame: Captured,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded: Option<BorrowedStack<'a>>,
}

impl TryFrom<(u64, Frame)> for BorrowedRecord<'_> {
    type Error = Error;

    fn try_from((source_frame, frame): (u64, Frame)) -> Result<Self, Error> {
        Ok(Self {
            source_frame: source_frame.try_into()?,
            frame: frame.try_into()?,
            decoded: None,
        })
    }
}

impl<'a> TryFrom<(u64, Frame, &'a DecodedPacket)> for BorrowedRecord<'a> {
    type Error = Error;

    fn try_from(
        (source_frame, frame, decoded): (u64, Frame, &'a DecodedPacket),
    ) -> Result<Self, Error> {
        Ok(Self {
            source_frame: source_frame.try_into()?,
            frame: frame.try_into()?,
            decoded: Some(BorrowedStack::from(decoded)),
        })
    }
}

impl crate::output::stream::StreamRecord for BorrowedRecord<'_> {
    fn event_name(&self) -> &'static str {
        "frame"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Timestamp {
    pub unix_seconds: i64,
    pub nanoseconds: u32,
}

impl TryFrom<SystemTime> for Timestamp {
    type Error = Error;

    fn try_from(value: SystemTime) -> Result<Self, Self::Error> {
        let (seconds, nanoseconds) = unix_floor(value);
        Ok(Self {
            unix_seconds: i64::try_from(seconds).map_err(|_| Error::TimestampOutOfRange)?,
            nanoseconds,
        })
    }
}

impl std::fmt::Display for Timestamp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.unix_seconds >= 0 || self.nanoseconds == 0 {
            return write!(formatter, "{}.{:09}", self.unix_seconds, self.nanoseconds);
        }
        let whole_seconds = self.unix_seconds.saturating_add(1).saturating_neg();
        let fractional = NANOS_PER_SECOND.saturating_sub(self.nanoseconds);
        write!(formatter, "-{whole_seconds}.{fractional:09}")
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Source {
    pub number: u64,
    pub timestamp: Timestamp,
}

impl TryFrom<&packetcraftr_core::analysis::provenance::SourceFrame> for Source {
    type Error = Error;

    fn try_from(
        frame: &packetcraftr_core::analysis::provenance::SourceFrame,
    ) -> Result<Self, Error> {
        Ok(Self {
            number: frame.number,
            timestamp: Timestamp::try_from(frame.timestamp)?,
        })
    }
}

published_enum! {
    pub enum Direction from packetcraftr_core::frame::Direction {
        Inbound => "inbound",
        Outbound => "outbound",
        Unknown => "unknown",
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ByteRange {
    pub start: usize,
    pub end: usize,
}

impl From<layout::ByteRange> for ByteRange {
    fn from(value: layout::ByteRange) -> Self {
        Self {
            start: value.start,
            end: value.end,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct FieldLayout {
    pub name: &'static str,
    pub range: ByteRange,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LayerLayout {
    pub index: usize,
    pub protocol: &'static str,
    pub range: ByteRange,
    pub fields: Vec<FieldLayout>,
}

impl From<layout::LayerLayout> for LayerLayout {
    fn from(value: layout::LayerLayout) -> Self {
        Self {
            index: value.index,
            protocol: value.protocol.as_str(),
            range: value.range.into(),
            fields: value
                .fields
                .iter()
                .map(|field| FieldLayout {
                    name: field.name(value.schema).unwrap_or_default(),
                    range: field.range.into(),
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Layout {
    pub layers: Vec<LayerLayout>,
}

impl From<layout::PacketLayout> for Layout {
    fn from(value: layout::PacketLayout) -> Self {
        Self {
            layers: value.layers.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<&layout::PacketLayout> for Layout {
    fn from(value: &layout::PacketLayout) -> Self {
        value.clone().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Wire {
    #[serde(rename = "bytes_hex", serialize_with = "hex")]
    bytes: Bytes,
    pub length: u64,
}

impl From<Bytes> for Wire {
    fn from(bytes: Bytes) -> Self {
        Self {
            length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            bytes,
        }
    }
}

impl Wire {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Captured {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<Timestamp>,
    pub captured_length: u32,
    pub original_length: u32,
    pub link_type: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<Direction>,
    #[serde(rename = "bytes_hex", serialize_with = "hex")]
    bytes: Bytes,
}

impl TryFrom<Frame> for Captured {
    type Error = Error;

    fn try_from(frame: Frame) -> Result<Self, Error> {
        Ok(Self {
            timestamp: frame.timestamp.map(Timestamp::try_from).transpose()?,
            captured_length: frame.captured_length(),
            original_length: frame.original_length(),
            link_type: frame.link_type.0,
            interface: frame.interface,
            direction: frame.direction.map(Into::into),
            bytes: frame.bytes().clone(),
        })
    }
}

impl Captured {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn bytes_hex(&self) -> impl std::fmt::Display + '_ {
        CompactHex(&self.bytes)
    }
}

fn hex<S: Serializer>(bytes: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
    CompactHex(bytes).serialize(serializer)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Stack {
    pub packet: packetcraftr_core::document::Packet,
    pub layout: Layout,
    pub diagnostics: Vec<Diagnostic>,
}

impl From<&DecodedPacket> for Stack {
    fn from(decoded: &DecodedPacket) -> Self {
        Self {
            packet: packetcraftr_core::document::Packet::from_packet(&decoded.packet),
            layout: (&decoded.layout).into(),
            diagnostics: decoded
                .diagnostics
                .iter()
                .cloned()
                .map(Into::into)
                .collect(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BorrowedDiagnostic<'a>(pub &'a packetcraftr_core::diagnostic::Diagnostic);

impl Serialize for BorrowedDiagnostic<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count =
            3 + usize::from(self.0.layer.is_some()) + usize::from(self.0.field.is_some());
        let mut state = serializer.serialize_struct("Diagnostic", field_count)?;
        state.serialize_field("code", self.0.code)?;
        state.serialize_field("severity", &Severity::from(self.0.severity))?;
        state.serialize_field("message", self.0.message.as_str())?;
        if let Some(layer) = self.0.layer {
            state.serialize_field("layer", &layer)?;
        }
        if let Some(field) = self.0.field {
            state.serialize_field("field", field)?;
        }
        state.end()
    }
}

struct BorrowedDiagnostics<'a>(&'a [packetcraftr_core::diagnostic::Diagnostic]);

impl Serialize for BorrowedDiagnostics<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for diagnostic in self.0 {
            seq.serialize_element(&BorrowedDiagnostic(diagnostic))?;
        }
        seq.end()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BorrowedLayout<'a>(pub &'a layout::PacketLayout);

impl Serialize for BorrowedLayout<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Layout", 1)?;
        state.serialize_field("layers", &BorrowedLayerLayouts(&self.0.layers))?;
        state.end()
    }
}

struct BorrowedLayerLayouts<'a>(&'a [layout::LayerLayout]);

impl Serialize for BorrowedLayerLayouts<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for layer in self.0 {
            seq.serialize_element(&BorrowedLayerLayout(layer))?;
        }
        seq.end()
    }
}

struct BorrowedLayerLayout<'a>(&'a layout::LayerLayout);

impl Serialize for BorrowedLayerLayout<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("LayerLayout", 4)?;
        state.serialize_field("index", &self.0.index)?;
        state.serialize_field("protocol", self.0.protocol.as_str())?;
        state.serialize_field("range", &ByteRange::from(self.0.range))?;
        state.serialize_field(
            "fields",
            &BorrowedFieldLayouts {
                schema: self.0.schema,
                fields: &self.0.fields,
            },
        )?;
        state.end()
    }
}

struct BorrowedFieldLayouts<'a> {
    schema: &'static packetcraftr_core::layer::Schema,
    fields: &'a [layout::FieldLayout],
}

impl Serialize for BorrowedFieldLayouts<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.fields.len()))?;
        for field in self.fields {
            seq.serialize_element(&FieldLayout {
                name: field.name(self.schema).unwrap_or_default(),
                range: field.range.into(),
            })?;
        }
        seq.end()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BorrowedStack<'a> {
    pub packet: packetcraftr_core::document::BorrowedPacket<'a>,
    pub layout: BorrowedLayout<'a>,
    pub diagnostics: &'a [packetcraftr_core::diagnostic::Diagnostic],
}

impl<'a> From<&'a DecodedPacket> for BorrowedStack<'a> {
    fn from(decoded: &'a DecodedPacket) -> Self {
        Self {
            packet: packetcraftr_core::document::BorrowedPacket::new(&decoded.packet),
            layout: BorrowedLayout(&decoded.layout),
            diagnostics: &decoded.diagnostics,
        }
    }
}

impl Serialize for BorrowedStack<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Stack", 3)?;
        state.serialize_field("packet", &self.packet)?;
        state.serialize_field("layout", &self.layout)?;
        state.serialize_field("diagnostics", &BorrowedDiagnostics(self.diagnostics))?;
        state.end()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Decoded {
    pub frame: Captured,
    pub packet: packetcraftr_core::document::Packet,
    pub layout: Layout,
    pub diagnostics: Vec<Diagnostic>,
}

impl TryFrom<DecodedPacket> for Decoded {
    type Error = Error;

    fn try_from(decoded: DecodedPacket) -> Result<Self, Error> {
        let DecodedPacket {
            packet,
            frame,
            layout,
            diagnostics,
        } = decoded;
        Ok(Self {
            frame: frame.try_into()?,
            packet: packetcraftr_core::document::Packet::from_packet(&packet),
            layout: layout.into(),
            diagnostics: diagnostics.into_iter().map(Into::into).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    use bytes::Bytes;
    use packetcraftr_core::build::Builder;
    use packetcraftr_core::decode::{Dissector, Options as DecodeOptions};
    use packetcraftr_core::diagnostic::{Diagnostic as CoreDiagnostic, Severity as CoreSeverity};
    use packetcraftr_core::frame::{Frame, LinkType};
    use packetcraftr_core::packet::Packet;
    use packetcraftr_core::protocol::application::dns::{
        Dns, Edns, EdnsOption, Question, Record as DnsRecord, RecordValue,
    };
    use packetcraftr_core::protocol::builtin;
    use packetcraftr_core::protocol::link::Ethernet;
    use packetcraftr_core::protocol::network::Ipv4;
    use packetcraftr_core::protocol::transport::{Tcp, Udp};

    use super::{BorrowedRecord, Record};

    fn build_and_decode(packet: Packet) -> (Frame, packetcraftr_core::decode::DecodedPacket) {
        let registry = builtin::registry();
        let encoded = Builder::new(Arc::clone(&registry))
            .build(packet, Default::default(), Default::default())
            .unwrap();
        let frame = Frame::new(
            Some(UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789)),
            LinkType::ETHERNET,
            encoded.bytes,
        )
        .unwrap();
        let decoded = Dissector::new(registry)
            .decode(frame.clone(), DecodeOptions::default())
            .unwrap();
        (frame, decoded)
    }

    #[test]
    fn borrowed_record_matches_owned_record_for_dns_and_diagnostics() {
        let mut packet = Packet::default();
        packet.push(Ethernet::default());
        packet.push(Ipv4 {
            source: Ipv4Addr::new(8, 8, 8, 8),
            destination: Ipv4Addr::new(192, 0, 2, 1),
            ..Ipv4::default()
        });
        packet.push(Udp {
            source_port: 53,
            destination_port: 54321,
            ..Udp::default()
        });
        let mut dns = Dns::default();
        dns.id = 0x4242;
        dns.response = true;
        dns.recursion_desired = true;
        dns.recursion_available = true;
        dns.questions = vec![Question {
            name: "www.example.com.".parse().unwrap(),
            query_type: 1,
            class: 1,
        }];
        dns.answers = vec![DnsRecord {
            owner: "www.example.com.".parse().unwrap(),
            class: 1,
            ttl: 300,
            value: RecordValue::A(Ipv4Addr::new(93, 184, 216, 34)),
        }];
        dns.authorities = vec![DnsRecord {
            owner: "example.com.".parse().unwrap(),
            class: 1,
            ttl: 3600,
            value: RecordValue::Ns("ns1.example.com.".parse().unwrap()),
        }];
        dns.additionals = vec![DnsRecord::opt(Edns {
            udp_payload_size: 1232,
            extended_response_code: 0,
            version: 0,
            dnssec_ok: true,
            flags: 0x8000,
            options: vec![EdnsOption {
                code: 10,
                data: Bytes::from_static(&[1, 2, 3, 4]),
            }],
        })];
        packet.push(dns);
        let (frame, mut decoded) = build_and_decode(packet);
        decoded.diagnostics.push(
            CoreDiagnostic::new(CoreSeverity::Warning, "decode.test_warn", "test warning")
                .at_layer(3)
                .at_field("questions"),
        );
        decoded.diagnostics.push(CoreDiagnostic::new(
            CoreSeverity::Info,
            "decode.test_info",
            "plain info",
        ));

        let owned = Record::try_from((1, frame.clone(), &decoded)).unwrap();
        let borrowed = BorrowedRecord::try_from((1, frame, &decoded)).unwrap();
        assert_eq!(
            serde_json::to_string(&borrowed).unwrap(),
            serde_json::to_string(&owned).unwrap()
        );
    }

    #[test]
    fn borrowed_record_matches_owned_record_for_tcp_and_undissected() {
        let mut packet = Packet::default();
        packet.push(Ethernet::default());
        packet.push(Ipv4 {
            source: Ipv4Addr::new(192, 0, 2, 10),
            destination: Ipv4Addr::new(198, 51, 100, 20),
            ..Ipv4::default()
        });
        packet.push(Tcp {
            source_port: 51515,
            destination_port: 443,
            ..Tcp::default()
        });
        let (frame, decoded) = build_and_decode(packet);

        let owned = Record::try_from((7, frame.clone(), &decoded)).unwrap();
        let borrowed = BorrowedRecord::try_from((7, frame.clone(), &decoded)).unwrap();
        assert_eq!(
            serde_json::to_string(&borrowed).unwrap(),
            serde_json::to_string(&owned).unwrap()
        );

        let owned_plain = Record::try_from((7, frame.clone())).unwrap();
        let borrowed_plain = BorrowedRecord::try_from((7, frame)).unwrap();
        assert_eq!(
            serde_json::to_string(&borrowed_plain).unwrap(),
            serde_json::to_string(&owned_plain).unwrap()
        );
    }
}
