// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use bytes::Bytes;

use super::pcapng::{
    interface_description_base_length, simple_packet_captured_length, validate_copyable_option,
    validate_metadata_options, validate_rewritable_packet_flags,
};
use super::wire::{
    PCAPNG_CUSTOM_BLOCK, PCAPNG_OPTION_COMMENT, PCAPNG_OPTION_CUSTOM_BINARY,
    PCAPNG_OPTION_CUSTOM_UTF8, PCAPNG_OPTION_END, PCAPNG_OPTION_EPB_FLAGS, PCAPNG_OPTION_EPB_HASH,
    PCAPNG_OPTION_IF_RXSPEED, PCAPNG_OPTION_IF_SPEED, PCAPNG_OPTION_IF_TSOFFSET,
    PCAPNG_OPTION_IF_TSRESOL, PCAPNG_OPTION_IF_TXSPEED,
};
use super::{
    Budget, CaptureHeader, DEFAULT_MAX_METADATA_BYTES_PER_FRAME, DEFAULT_MAX_OPTIONS_PER_BLOCK,
    Endianness, Error, Format, Interface, Limits, MetadataBlockKind, PacketBlockKind, PcapNgOption,
    PcapNgOptions, Reader, RecordKind, Section, Writer,
};
use crate::{error::BoundaryError, frame::Frame};
use std::io::{Read, Write};
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct MapReport {
    pub frames_read: u64,
    pub frames_changed: u64,
    pub captured_bytes_read: u64,
    pub captured_bytes_written: u64,
    pub interfaces: usize,
    pub source_metadata_records: u64,
}
/// Output can be partial on failure; publish a temporary file on success.
pub fn map_frames<R: Read, W: Write, F>(
    reader: &mut Reader<R>,
    output: &mut Writer<W>,
    limits: Limits,
    maximum_growth: usize,
    map: F,
) -> Result<MapReport, Error>
where
    F: FnMut(u64, &Frame) -> Result<Frame, BoundaryError>,
{
    map_records(
        reader,
        output,
        limits,
        maximum_growth,
        Metadata::InterfaceOptions,
        map,
    )
}

/// Maps frames into a fresh capture while dropping optional source metadata.
pub fn map_frames_without_metadata<R: Read, W: Write, F>(
    reader: &mut Reader<R>,
    output: &mut Writer<W>,
    limits: Limits,
    maximum_growth: usize,
    map: F,
) -> Result<MapReport, Error>
where
    F: FnMut(u64, &Frame) -> Result<Frame, BoundaryError>,
{
    map_records(reader, output, limits, maximum_growth, Metadata::Strip, map)
}

/// Rewrites a fresh capture reader to PCAPNG, preserving source section byte order and metadata.
/// Simple Packet Blocks may require additional sections to preserve their saved lengths.
/// The caller can stage the destination to publish it only on success.
pub fn map_frames_preserving_metadata<R: Read, W: Write, F>(
    reader: &mut Reader<R>,
    destination: W,
    options: PcapNgOptions,
    maximum_growth: usize,
    map: F,
) -> Result<(W, MapReport), Error>
where
    F: FnMut(u64, &Frame) -> Result<Frame, BoundaryError>,
{
    let section = match reader.header() {
        CaptureHeader::PcapNg(section) => {
            validate_copyable_options(&section.options)?;
            Some(section)
        }
        CaptureHeader::Pcap(_) => None,
    };
    let mut output = Writer::pcapng_with_section(destination, options, section)?;
    let report = map_records(
        reader,
        &mut output,
        options.stream_limits,
        maximum_growth,
        Metadata::Preserve,
        map,
    )?;
    Ok((output.into_inner(), report))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Metadata {
    Preserve,
    InterfaceOptions,
    Strip,
}

enum InterfaceEncoding {
    Copy(Bytes),
    Encode(Vec<PcapNgOption>),
}

struct InterfaceBlock {
    description: Interface,
    encoding: InterfaceEncoding,
}

impl InterfaceBlock {
    fn write<W: Write>(&self, output: &mut Writer<W>, snap_len: u32) -> Result<u32, Error> {
        let description = Interface {
            snap_len,
            ..self.description.clone()
        };
        match &self.encoding {
            InterfaceEncoding::Copy(raw) => output.copy_interface_block(description, raw),
            InterfaceEncoding::Encode(options) => {
                output.add_interface_description_with_options(description, options)
            }
        }
    }
}

#[derive(Default)]
struct MappedSection {
    header: Option<Section>,
    interfaces: Vec<InterfaceBlock>,
    interface_bytes: usize,
}

struct RepeatedMetadata {
    interfaces: usize,
    bytes: usize,
}

impl MappedSection {
    fn remember(&mut self, interface: InterfaceBlock, bytes: usize) {
        self.interface_bytes = self.interface_bytes.saturating_add(bytes);
        if self.interface_bytes <= DEFAULT_MAX_METADATA_BYTES_PER_FRAME {
            self.interfaces.push(interface);
        } else {
            self.interfaces.clear();
        }
    }

    fn packet_interface<W: Write>(
        &self,
        output: &mut Writer<W>,
        local_id: u32,
        frame: &Frame,
        simple: bool,
        repeated: &mut RepeatedMetadata,
    ) -> Result<u32, Error> {
        let (base, interfaces) = output.pcapng_section()?;
        let current = interfaces
            .get(local_id as usize)
            .ok_or(Error::UndefinedInterface {
                interface: local_id,
                available: interfaces.len(),
            })?;
        let captured = frame.captured_length();
        let fits = if simple {
            captured == simple_packet_captured_length(frame.original_length(), current.snap_len)
        } else {
            current.snap_len == 0 || captured <= current.snap_len
        };
        if fits || local_id != 0 {
            return Ok(base + local_id);
        }
        let header_bytes = self.header.as_ref().map_or(28, |header| header.raw.len());
        let repeated_bytes = repeated
            .bytes
            .saturating_add(self.interface_bytes)
            .saturating_add(header_bytes);
        if repeated_bytes > DEFAULT_MAX_METADATA_BYTES_PER_FRAME {
            return Err(Error::MetadataByteLimit {
                limit: DEFAULT_MAX_METADATA_BYTES_PER_FRAME,
            });
        }
        if self.interfaces.len() != interfaces.len() {
            return Err(Error::TransformMetadata(
                "unavailable section interface metadata",
            ));
        }
        let first = &self.interfaces[0];
        let snap_len = if simple && frame.is_truncated() {
            captured
        } else {
            first.description.snap_len
        };

        // Simple packets infer captured length from the first interface. Keep local IDs
        // stable when repeating descriptions so retained packet and metadata blocks still match.
        output.start_section_with(self.header.as_ref())?;
        let id = first.write(output, snap_len)?;
        for interface in &self.interfaces[1..] {
            interface.write(output, interface.description.snap_len)?;
        }
        repeated.interfaces += self.interfaces.len();
        repeated.bytes = repeated_bytes;
        Ok(id)
    }
}

fn map_records<R: Read, W: Write, F>(
    reader: &mut Reader<R>,
    output: &mut Writer<W>,
    limits: Limits,
    maximum_growth: usize,
    metadata: Metadata,
    mut map: F,
) -> Result<MapReport, Error>
where
    F: FnMut(u64, &Frame) -> Result<Frame, BoundaryError>,
{
    let mut budget = Budget::new(limits)?;
    if output.format() != Format::PcapNg {
        return Err(Error::WrongWriterFormat {
            expected: Format::PcapNg,
            actual: output.format(),
        });
    }
    if maximum_growth > 256 {
        return Err(Error::TransformMetadata(
            "more than 256 growth bytes per frame",
        ));
    }
    let starting_bytes = output.captured_bytes_written();
    let mut report = MapReport::default();
    let mut endianness = reader.endianness();
    let mut section = MappedSection::default();
    let mut repeated = RepeatedMetadata {
        interfaces: 0,
        bytes: 0,
    };
    reader.refuse_declared_fcs()?;
    match reader.header() {
        CaptureHeader::Pcap(_) => {
            for interface in reader.interfaces() {
                let description = grow_interface(interface.clone(), maximum_growth)?;
                let id = output.add_interface_description_with_options(description, &[])?;
                if id as usize != report.interfaces {
                    return Err(Error::TransformMetadata("nonempty output interface table"));
                }
                report.interfaces += 1;
            }
        }
        CaptureHeader::PcapNg(header) if metadata == Metadata::Preserve => {
            section.header = Some(header.clone());
        }
        CaptureHeader::PcapNg(_) => {}
    }
    while let Some(record) = reader.next_record()? {
        let raw = &record.raw;
        match record.kind {
            RecordKind::Metadata(block) => {
                report.source_metadata_records += 1;
                match block {
                    MetadataBlockKind::Section(header) => {
                        endianness = header.endianness;
                        section = MappedSection::default();
                        if metadata == Metadata::Preserve {
                            validate_copyable_options(&header.options)?;
                            section.header = Some(header);
                        }
                        output.start_section_with(section.header.as_ref())?;
                    }
                    MetadataBlockKind::InterfaceDescription {
                        global_id,
                        interface,
                        options,
                        ..
                    } => {
                        reader.refuse_declared_fcs()?;
                        let description = grow_interface(interface, maximum_growth)?;
                        let (encoding, retained_bytes) = match metadata {
                            Metadata::Preserve => {
                                validate_copyable_options(&options)?;
                                (InterfaceEncoding::Copy(raw.clone()), raw.len())
                            }
                            Metadata::InterfaceOptions => {
                                let options =
                                    interface_options(&options, endianness, output.endianness())?;
                                (
                                    InterfaceEncoding::Encode(options),
                                    raw.len().saturating_add(4),
                                )
                            }
                            Metadata::Strip => (
                                InterfaceEncoding::Encode(Vec::new()),
                                interface_description_base_length(&description),
                            ),
                        };
                        let interface = InterfaceBlock {
                            description,
                            encoding,
                        };
                        let expected_id = global_id as usize + repeated.interfaces;
                        let id = interface.write(output, interface.description.snap_len)?;
                        if id as usize != expected_id {
                            return Err(Error::TransformMetadata(
                                "nonempty output interface table",
                            ));
                        }
                        report.interfaces += 1;
                        section.remember(interface, retained_bytes);
                    }
                    other if metadata == Metadata::Preserve => match other {
                        MetadataBlockKind::NameResolution { .. }
                        | MetadataBlockKind::InterfaceStatistics { .. } => {
                            validate_metadata_options(
                                raw,
                                endianness,
                                matches!(other, MetadataBlockKind::NameResolution { .. }),
                            )?;
                            output.copy_metadata_block(raw)?;
                        }
                        MetadataBlockKind::Custom {
                            block_type: PCAPNG_CUSTOM_BLOCK,
                            ..
                        } => {
                            if raw.len() < 16 {
                                return Err(Error::TransformMetadata(
                                    "malformed PCAPNG custom block",
                                ));
                            }
                            output.copy_metadata_block(raw)?;
                        }
                        _ => return Err(Error::TransformMetadata("unsupported PCAPNG block")),
                    },
                    _ => {}
                }
            }
            RecordKind::Packet {
                block,
                options,
                interface_id,
                ..
            } => {
                validate_rewritable_packet_flags(&options, endianness, "malformed packet flags")
                    .map_err(Error::TransformMetadata)?;
                let frame = record
                    .frame
                    .ok_or(Error::TransformMetadata("packet record without frame"))?;
                budget.charge(frame.captured_length())?;
                (report.frames_read, report.captured_bytes_read) =
                    (budget.frames(), budget.captured_bytes());
                let mut changed =
                    map(report.frames_read, &frame).map_err(|source| Error::Transform {
                        number: report.frames_read,
                        source,
                    })?;
                if changed.timestamp != frame.timestamp
                    || changed.interface != frame.interface
                    || changed.link_type != frame.link_type
                    || changed.direction != frame.direction
                {
                    return Err(Error::TransformIdentity {
                        number: report.frames_read,
                    });
                }
                if changed.bytes().len() > frame.bytes().len().saturating_add(maximum_growth) {
                    return Err(Error::TransformMetadata(
                        "mapper exceeded declared frame growth",
                    ));
                }
                let was_changed = changed != frame;
                if was_changed {
                    report.frames_changed += 1;
                }
                let preserve = metadata == Metadata::Preserve && block != PacketBlockKind::Classic;
                if preserve {
                    validate_packet_options(block, &options, changed.bytes() != frame.bytes())?;
                }
                let simple = block == PacketBlockKind::Simple;
                changed.interface = Some(section.packet_interface(
                    output,
                    interface_id.unwrap_or(0),
                    &changed,
                    simple,
                    &mut repeated,
                )?);
                if simple {
                    output.write_simple_frame(&changed)?;
                } else if preserve {
                    output.write_mapped_frame(&changed, &frame, raw, was_changed)?;
                } else {
                    output.write_frame(&changed)?;
                }
            }
        }
    }
    report.interfaces += repeated.interfaces;
    report.captured_bytes_written = output.captured_bytes_written() - starting_bytes;
    Ok(report)
}
fn validate_copyable_options(options: &[PcapNgOption]) -> Result<(), Error> {
    if options.len() > DEFAULT_MAX_OPTIONS_PER_BLOCK {
        return Err(Error::OptionLimit {
            limit: DEFAULT_MAX_OPTIONS_PER_BLOCK,
        });
    }
    options
        .iter()
        .try_for_each(|option| validate_copyable_option(option.code))
}

fn validate_packet_options(
    block: PacketBlockKind,
    options: &[PcapNgOption],
    changed: bool,
) -> Result<(), Error> {
    validate_copyable_options(options)?;
    if !changed {
        return Ok(());
    }
    for option in options {
        match option.code {
            PCAPNG_OPTION_COMMENT
            | PCAPNG_OPTION_EPB_FLAGS
            | PCAPNG_OPTION_CUSTOM_UTF8
            | PCAPNG_OPTION_CUSTOM_BINARY => {}
            PCAPNG_OPTION_EPB_HASH => {
                return Err(Error::TransformMetadata("hash of an edited packet"));
            }
            // These Enhanced Packet Block options describe capture provenance.
            4..=8 if block == PacketBlockKind::Enhanced => {}
            _ => {
                return Err(Error::TransformMetadata(
                    "unknown option on an edited packet",
                ));
            }
        }
    }
    Ok(())
}

fn grow_interface(mut interface: Interface, growth: usize) -> Result<Interface, Error> {
    if interface.snap_len != 0 {
        interface.snap_len =
            interface
                .snap_len
                .checked_add(growth as u32)
                .ok_or(Error::InvalidData {
                    format: Format::PcapNg,
                    reason: "rewritten interface snapshot length overflows",
                })?;
    }
    Ok(interface)
}

fn interface_options(
    options: &[PcapNgOption],
    source: Endianness,
    target: Endianness,
) -> Result<Vec<PcapNgOption>, Error> {
    options
        .iter()
        .filter(|option| {
            !matches!(
                option.code,
                PCAPNG_OPTION_END | PCAPNG_OPTION_IF_TSRESOL | PCAPNG_OPTION_IF_TSOFFSET
            )
        })
        .map(|option| rewrite_interface_option(option, source, target))
        .collect()
}

fn rewrite_interface_option(
    option: &PcapNgOption,
    source: Endianness,
    target: Endianness,
) -> Result<PcapNgOption, Error> {
    if source == target
        || !matches!(
            option.code,
            PCAPNG_OPTION_IF_SPEED | PCAPNG_OPTION_IF_TXSPEED | PCAPNG_OPTION_IF_RXSPEED
        )
    {
        return Ok(option.clone());
    }
    let value: [u8; 8] = option
        .value
        .as_ref()
        .try_into()
        .map_err(|_| Error::TransformMetadata("malformed interface speed"))?;
    Ok(PcapNgOption {
        code: option.code,
        value: value.into_iter().rev().collect::<Vec<_>>().into(),
    })
}
