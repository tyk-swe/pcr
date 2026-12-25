// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(test)]
mod tests;

use std::io::{self, Read, Write};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use serde::Serialize;

use super::pcapng::{validate_copyable_option, validate_metadata_options};
use super::{
    Budget, CaptureHeader, Error, Interface, Limits, MetadataBlockKind, PacketBlockKind,
    PcapHeader, PcapNgOptions, PcapOptions, Reader, RecordKind, Section, Writer,
};
use crate::error::BoundaryError;
use crate::frame::LinkType;

/// Hard upper bound on output files produced by one offline split.
pub const MAX_SPLIT_FILES: usize = 65_536;

/// Configuration for splitting a capture stream into standalone chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitOptions {
    pub max_packets: Option<u64>,
    pub max_bytes: Option<u64>,
    pub interval: Option<Duration>,
    pub max_files: Option<usize>,
    pub max_frame_bytes: usize,
    pub max_interfaces: usize,
    pub stream_limits: Limits,
}

impl Default for SplitOptions {
    fn default() -> Self {
        Self {
            max_packets: None,
            max_bytes: None,
            interval: None,
            max_files: None,
            max_frame_bytes: crate::frame::DEFAULT_MAX_SIZE,
            max_interfaces: super::DEFAULT_MAX_INTERFACES_PER_SECTION,
            stream_limits: Limits::default(),
        }
    }
}

impl SplitOptions {
    pub fn validate(&self) -> Result<(), Error> {
        self.stream_limits.validate()?;
        if self.max_packets.is_none() && self.max_bytes.is_none() && self.interval.is_none() {
            return Err(Error::SplitOption(
                "split requires at least one threshold: --packets, --bytes, or --interval-ms",
            ));
        }
        if self.max_packets == Some(0) {
            return Err(Error::SplitOption("--packets must be greater than zero"));
        }
        if self.max_bytes == Some(0) {
            return Err(Error::SplitOption("--bytes must be greater than zero"));
        }
        if self.interval == Some(Duration::ZERO) {
            return Err(Error::SplitOption(
                "--interval-ms must be greater than zero",
            ));
        }
        if let Some(limit) = self.max_files
            && (limit == 0 || limit > MAX_SPLIT_FILES)
        {
            return Err(Error::SplitOption(
                "--max-files must be between 1 and 65536",
            ));
        }
        Ok(())
    }

    fn effective_max_files(&self) -> usize {
        self.max_files.unwrap_or(MAX_SPLIT_FILES)
    }
}

/// Summary metadata for one output file produced by [`split`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SplitChunk {
    pub index: u64,
    pub frames: u64,
    pub capture_bytes: u64,
    pub encoded_bytes: Option<u64>,
    pub first_source_frame: u64,
    pub last_source_frame: u64,
}

/// Aggregate summary returned by [`split`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SplitReport {
    pub frames_read: u64,
    pub frames_written: u64,
    pub captured_bytes_read: u64,
    pub captured_bytes_written: u64,
    pub interfaces: usize,
    pub chunks: Vec<SplitChunk>,
}

struct Counted<W> {
    inner: W,
    bytes: u64,
}

impl<W> Counted<W> {
    fn new(inner: W) -> Self {
        Self { inner, bytes: 0 }
    }

    fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for Counted<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.bytes = self.bytes.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

enum SourceLayout {
    Pcap {
        header: PcapHeader,
        link_type: LinkType,
    },
    PcapNg {
        section: Section,
        interfaces: Vec<(Interface, Bytes)>,
        section_metadata: Vec<Bytes>,
    },
}

struct ActiveChunk<W> {
    chunk_index: usize,
    writer: Writer<Counted<W>>,
    header_bytes: u64,
    frames: u64,
    first_source_frame: Option<u64>,
    last_source_frame: Option<u64>,
    started_at: Option<SystemTime>,
}

impl<W: Write> ActiveChunk<W> {
    fn open(
        chunk_index: usize,
        sink: W,
        layout: &SourceLayout,
        options: &SplitOptions,
    ) -> Result<Self, Error> {
        let counted = Counted::new(sink);
        let writer = match layout {
            SourceLayout::Pcap { header, link_type } => {
                let snap_len = if header.snap_len == 0 {
                    options.max_frame_bytes
                } else {
                    header.snap_len as usize
                };
                Writer::pcap_with_options(
                    counted,
                    *link_type,
                    PcapOptions {
                        endianness: header.endianness,
                        timestamp_resolution: header.timestamp_resolution,
                        snap_len,
                        max_size: options.max_frame_bytes,
                        stream_limits: options.stream_limits,
                    },
                )?
            }
            SourceLayout::PcapNg {
                section,
                interfaces,
                section_metadata,
            } => {
                let mut writer = Writer::pcapng_with_section(
                    counted,
                    PcapNgOptions {
                        endianness: section.endianness,
                        max_size: options.max_frame_bytes,
                        max_interfaces: options.max_interfaces,
                        stream_limits: options.stream_limits,
                    },
                    Some(section),
                )?;
                for (description, raw) in interfaces {
                    writer.copy_interface_block(description.clone(), raw)?;
                }
                for raw in section_metadata {
                    writer.copy_metadata_block(raw)?;
                }
                writer
            }
        };
        let header_bytes = writer.get_ref().bytes;
        Ok(Self {
            chunk_index,
            writer,
            header_bytes,
            frames: 0,
            first_source_frame: None,
            last_source_frame: None,
            started_at: None,
        })
    }

    fn current_bytes(&self) -> u64 {
        self.writer.get_ref().bytes
    }

    fn exceeds_byte_limit(&self, options: &SplitOptions, block_bytes: u64) -> bool {
        options
            .max_bytes
            .is_some_and(|limit| self.current_bytes().saturating_add(block_bytes) > limit)
    }

    fn should_rotate_for_metadata(&self, options: &SplitOptions, block_bytes: u64) -> bool {
        let packet_boundary = options
            .max_packets
            .is_some_and(|limit| self.frames >= limit);
        self.frames > 0 && (packet_boundary || self.exceeds_byte_limit(options, block_bytes))
    }

    fn finish<G>(mut self, finish_chunk: &mut G) -> Result<SplitChunk, Error>
    where
        G: FnMut(usize, W, &SplitChunk) -> Result<Option<u64>, BoundaryError>,
    {
        self.writer.flush()?;
        let capture_bytes = self.writer.get_ref().bytes;
        let inner = self.writer.into_inner().into_inner();
        let mut chunk = SplitChunk {
            index: (self.chunk_index + 1) as u64,
            frames: self.frames,
            capture_bytes,
            encoded_bytes: None,
            first_source_frame: self.first_source_frame.unwrap_or(0),
            last_source_frame: self.last_source_frame.unwrap_or(0),
        };
        let encoded =
            finish_chunk(self.chunk_index, inner, &chunk).map_err(|source| Error::SplitSink {
                chunk: self.chunk_index,
                source,
            })?;
        chunk.encoded_bytes = encoded;
        Ok(chunk)
    }
}

/// Splits a capture stream into standalone capture chunks.
///
/// `open_chunk` is called lazily when a chunk receives its first frame, with a
/// zero-based chunk index. `finish_chunk` is called when a chunk is rotated or
/// at end-of-stream and may return the final on-disk byte length.
pub fn split<R, W, F, G>(
    reader: &mut Reader<R>,
    options: SplitOptions,
    mut open_chunk: F,
    mut finish_chunk: G,
) -> Result<SplitReport, Error>
where
    R: Read,
    W: Write,
    F: FnMut(usize) -> Result<W, BoundaryError>,
    G: FnMut(usize, W, &SplitChunk) -> Result<Option<u64>, BoundaryError>,
{
    options.validate()?;
    let mut budget = Budget::new(options.stream_limits)?;
    let max_files = options.effective_max_files();
    reader.refuse_declared_fcs()?;

    let mut report = SplitReport::default();
    let mut layout = match reader.header() {
        CaptureHeader::Pcap(header) => {
            let link_type = reader
                .interfaces()
                .first()
                .map(|interface| interface.link_type)
                .unwrap_or(LinkType::ETHERNET);
            report.interfaces = reader.interfaces().len();
            SourceLayout::Pcap {
                header: header.clone(),
                link_type,
            }
        }
        CaptureHeader::PcapNg(section) => {
            section
                .options
                .iter()
                .try_for_each(|option| validate_copyable_option(option.code))?;
            SourceLayout::PcapNg {
                section: section.clone(),
                interfaces: Vec::new(),
                section_metadata: Vec::new(),
            }
        }
    };

    let mut active: Option<ActiveChunk<W>> = None;
    let mut next_chunk_index = 0usize;
    let mut section_chunks_closed = 0usize;
    let mut last_timestamp: Option<SystemTime> = None;

    while let Some(record) = reader.next_record()? {
        match record.kind {
            RecordKind::Metadata(block) => match block {
                MetadataBlockKind::Section(section) => {
                    section
                        .options
                        .iter()
                        .try_for_each(|option| validate_copyable_option(option.code))?;
                    if let SourceLayout::PcapNg {
                        section: current_section,
                        interfaces,
                        section_metadata,
                    } = &mut layout
                    {
                        *current_section = section.clone();
                        interfaces.clear();
                        section_metadata.clear();
                    }
                    if active.as_ref().is_some_and(|chunk| {
                        chunk.should_rotate_for_metadata(&options, section.raw.len() as u64)
                    }) {
                        if let Some(chunk) = active.take() {
                            report.chunks.push(chunk.finish(&mut finish_chunk)?);
                        }
                    } else if let Some(chunk) = active.as_mut() {
                        chunk.writer.start_section_with(Some(&section))?;
                    }
                    section_chunks_closed = 0;
                }
                MetadataBlockKind::InterfaceDescription {
                    interface,
                    options: interface_options,
                    ..
                } => {
                    reader.refuse_declared_fcs()?;
                    interface_options
                        .iter()
                        .try_for_each(|option| validate_copyable_option(option.code))?;
                    report.interfaces += 1;
                    if let SourceLayout::PcapNg { interfaces, .. } = &mut layout {
                        interfaces.push((interface.clone(), record.raw.clone()));
                    }
                    if active.as_ref().is_some_and(|chunk| {
                        chunk.should_rotate_for_metadata(&options, record.raw.len() as u64)
                    }) {
                        if let Some(chunk) = active.take() {
                            report.chunks.push(chunk.finish(&mut finish_chunk)?);
                            section_chunks_closed += 1;
                        }
                    } else if let Some(chunk) = active.as_mut() {
                        chunk.writer.copy_interface_block(interface, &record.raw)?;
                    }
                }
                MetadataBlockKind::NameResolution { .. } => {
                    let SourceLayout::PcapNg {
                        section,
                        section_metadata,
                        ..
                    } = &mut layout
                    else {
                        return Err(Error::TransformMetadata("unsupported PCAPNG block"));
                    };
                    validate_metadata_options(&record.raw, section.endianness, true)?;
                    section_metadata.push(record.raw.clone());
                    if active.as_ref().is_some_and(|chunk| {
                        chunk.should_rotate_for_metadata(&options, record.raw.len() as u64)
                    }) {
                        if let Some(chunk) = active.take() {
                            report.chunks.push(chunk.finish(&mut finish_chunk)?);
                            section_chunks_closed += 1;
                        }
                    } else if let Some(chunk) = active.as_mut() {
                        chunk.writer.copy_metadata_block(&record.raw)?;
                    }
                }
                MetadataBlockKind::DecryptionSecrets { .. } => {
                    let SourceLayout::PcapNg {
                        section_metadata, ..
                    } = &mut layout
                    else {
                        return Err(Error::TransformMetadata("unsupported PCAPNG block"));
                    };
                    if section_chunks_closed > 0
                        || active.as_ref().is_some_and(|chunk| {
                            chunk.exceeds_byte_limit(&options, record.raw.len() as u64)
                        })
                    {
                        return Err(Error::TransformMetadata(
                            "PCAPNG decryption secrets block cannot be preserved across split chunks",
                        ));
                    }
                    section_metadata.push(record.raw.clone());
                    if let Some(chunk) = active.as_mut() {
                        chunk.writer.copy_metadata_block(&record.raw)?;
                    }
                }
                MetadataBlockKind::InterfaceStatistics { .. } => {
                    return Err(Error::TransformMetadata(
                        "PCAPNG interface statistics cannot be preserved when splitting",
                    ));
                }
                MetadataBlockKind::Custom { .. } | MetadataBlockKind::Unknown { .. } => {
                    return Err(Error::TransformMetadata("unsupported PCAPNG block"));
                }
            },
            RecordKind::Packet {
                block,
                interface_id,
                options: packet_options,
                ..
            } => {
                let mut frame = record
                    .frame
                    .ok_or(Error::TransformMetadata("packet record without frame"))?;
                budget.charge(frame.captured_length())?;
                let frame_number = budget.frames();
                report.frames_read = frame_number;
                report.captured_bytes_read = budget.captured_bytes();

                let timestamp = if options.interval.is_some() {
                    let ts = frame.timestamp.ok_or(Error::SplitTimestampUnavailable {
                        frame: frame_number,
                    })?;
                    if let Some(previous) = last_timestamp
                        && ts < previous
                    {
                        return Err(Error::SplitClockRegression {
                            frame: frame_number,
                        });
                    }
                    last_timestamp = Some(ts);
                    Some(ts)
                } else {
                    None
                };

                let frame_bytes = match block {
                    PacketBlockKind::Classic => 16u64.saturating_add(frame.bytes().len() as u64),
                    PacketBlockKind::Enhanced
                    | PacketBlockKind::Simple
                    | PacketBlockKind::Obsolete => record.raw.len() as u64,
                };

                let header_bytes = match &layout {
                    SourceLayout::Pcap { .. } => 24u64,
                    SourceLayout::PcapNg {
                        section,
                        interfaces,
                        section_metadata,
                    } => {
                        let section_len = section.raw.len() as u64;
                        let idb_len: u64 = interfaces.iter().map(|(_, raw)| raw.len() as u64).sum();
                        let metadata_len: u64 =
                            section_metadata.iter().map(|raw| raw.len() as u64).sum();
                        section_len
                            .saturating_add(idb_len)
                            .saturating_add(metadata_len)
                    }
                };

                if let Some(limit) = options.max_bytes {
                    let required = header_bytes.saturating_add(frame_bytes);
                    if required > limit {
                        return Err(Error::SplitFrameTooLarge { required, limit });
                    }
                }

                let should_rotate = active.as_ref().is_some_and(|chunk| {
                    let packet_boundary = options
                        .max_packets
                        .is_some_and(|limit| chunk.frames >= limit);
                    let byte_boundary = options.max_bytes.is_some_and(|limit| {
                        chunk.current_bytes().saturating_add(frame_bytes) > limit
                    });
                    let interval_boundary = match (options.interval, chunk.started_at, timestamp) {
                        (Some(interval), Some(started), Some(ts)) => {
                            ts.duration_since(started).unwrap_or_default() >= interval
                        }
                        _ => false,
                    };
                    chunk.frames > 0 && (packet_boundary || byte_boundary || interval_boundary)
                });

                if should_rotate && let Some(chunk) = active.take() {
                    let finished = chunk.finish(&mut finish_chunk)?;
                    report.chunks.push(finished);
                    section_chunks_closed += 1;
                }

                if active.is_none() {
                    if next_chunk_index >= max_files {
                        return Err(Error::SplitFileLimit { limit: max_files });
                    }
                    let sink = open_chunk(next_chunk_index).map_err(|source| Error::SplitSink {
                        chunk: next_chunk_index,
                        source,
                    })?;
                    let chunk = ActiveChunk::open(next_chunk_index, sink, &layout, &options)?;
                    if let Some(limit) = options.max_bytes {
                        let required = chunk.header_bytes.saturating_add(frame_bytes);
                        if required > limit {
                            return Err(Error::SplitFrameTooLarge { required, limit });
                        }
                    }
                    active = Some(chunk);
                    next_chunk_index += 1;
                }

                let chunk = active.as_mut().expect("active chunk initialized");
                if let SourceLayout::PcapNg { .. } = &layout {
                    let (base, _) = chunk.writer.pcapng_section()?;
                    frame.interface = Some(base + interface_id.unwrap_or(0));
                }
                match block {
                    PacketBlockKind::Simple => chunk.writer.write_simple_frame(&frame)?,
                    PacketBlockKind::Enhanced | PacketBlockKind::Obsolete => {
                        packet_options
                            .iter()
                            .try_for_each(|option| validate_copyable_option(option.code))?;
                        chunk
                            .writer
                            .write_mapped_frame(&frame, &frame, &record.raw, false)?;
                    }
                    PacketBlockKind::Classic => {
                        chunk.writer.write_frame(&frame)?;
                    }
                }
                chunk.frames += 1;
                chunk.first_source_frame.get_or_insert(frame_number);
                chunk.last_source_frame = Some(frame_number);
                if chunk.started_at.is_none() {
                    chunk.started_at = timestamp;
                }
                report.frames_written += 1;
                report.captured_bytes_written = report
                    .captured_bytes_written
                    .saturating_add(frame.captured_length() as u64);
            }
        }
    }

    if let Some(chunk) = active.take() {
        let finished = chunk.finish(&mut finish_chunk)?;
        report.chunks.push(finished);
    }

    Ok(report)
}
