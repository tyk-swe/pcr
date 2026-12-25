// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::pcapng::{validate_copyable_option, validate_metadata_options};
use super::wire::PCAPNG_CUSTOM_BLOCK;
use super::{
    Budget, CaptureHeader, Endianness, Error, Limits, MetadataBlockKind, PacketBlockKind,
    PcapNgOptions, Reader, RecordKind, Writer,
};
use crate::error::BoundaryError;
use crate::frame::Frame;

/// Default packet-count rolling window, matching Wireshark `editcap -d`.
pub const DEFAULT_DEDUP_WINDOW_FRAMES: usize = 5;

/// Hard upper bound on entries retained in the deduplication rolling window.
pub const MAX_DEDUP_WINDOW_FRAMES: usize = 65_536;

/// Approximate per-entry memory footprint (digest, timestamp, map overhead).
const DEDUP_ENTRY_MEMORY_BYTES: usize = 96;

/// Configuration for rolling-window packet deduplication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DedupOptions {
    pub window_frames: Option<usize>,
    pub window_duration: Option<Duration>,
    pub ignore_bytes: usize,
    pub ignore_trailing_bytes: usize,
    pub max_window_entries: usize,
    pub max_window_bytes: usize,
    pub stream_limits: Limits,
}

impl Default for DedupOptions {
    fn default() -> Self {
        Self {
            window_frames: Some(DEFAULT_DEDUP_WINDOW_FRAMES),
            window_duration: None,
            ignore_bytes: 0,
            ignore_trailing_bytes: 0,
            max_window_entries: MAX_DEDUP_WINDOW_FRAMES,
            max_window_bytes: MAX_DEDUP_WINDOW_FRAMES * DEDUP_ENTRY_MEMORY_BYTES,
            stream_limits: Limits::default(),
        }
    }
}

impl DedupOptions {
    pub fn validate(&self) -> Result<(), Error> {
        self.stream_limits.validate()?;
        if self.window_frames.is_none() && self.window_duration.is_none() {
            return Err(Error::DedupOption(
                "dedup requires --window-frames or --window-ms",
            ));
        }
        if let Some(frames) = self.window_frames
            && (frames == 0 || frames > MAX_DEDUP_WINDOW_FRAMES)
        {
            return Err(Error::DedupOption(
                "--window-frames must be between 1 and 65536",
            ));
        }
        if self.window_duration == Some(Duration::ZERO) {
            return Err(Error::DedupOption("--window-ms must be greater than zero"));
        }
        if self.max_window_entries == 0 || self.max_window_entries > MAX_DEDUP_WINDOW_FRAMES {
            return Err(Error::DedupOption(
                "max_window_entries must be between 1 and 65536",
            ));
        }
        if self.max_window_bytes < DEDUP_ENTRY_MEMORY_BYTES {
            return Err(Error::DedupOption(
                "max_window_bytes must allow at least one entry",
            ));
        }
        Ok(())
    }

    fn effective_entry_limit(&self) -> usize {
        self.max_window_entries
            .min(self.max_window_bytes / DEDUP_ENTRY_MEMORY_BYTES)
            .max(1)
    }
}

/// Summary counts returned by [`dedup`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DedupReport {
    pub frames_read: u64,
    pub frames_kept: u64,
    pub frames_removed: u64,
    pub captured_bytes_read: u64,
    pub captured_bytes_written: u64,
    pub captured_bytes_removed: u64,
    pub interfaces: usize,
    pub source_metadata_records: u64,
}

struct WindowEntry {
    digest: [u8; 32],
    timestamp: Option<SystemTime>,
}

struct DedupWindow {
    entries: VecDeque<WindowEntry>,
    counts: HashMap<[u8; 32], usize>,
    max_frames: Option<usize>,
    max_duration: Option<Duration>,
    hard_limit: usize,
}

impl DedupWindow {
    fn new(options: &DedupOptions) -> Self {
        Self {
            entries: VecDeque::new(),
            counts: HashMap::new(),
            max_frames: options.window_frames,
            max_duration: options.window_duration,
            hard_limit: options.effective_entry_limit(),
        }
    }

    fn evict_expired(&mut self, now: SystemTime) {
        let Some(limit) = self.max_duration else {
            return;
        };
        while let Some(front) = self.entries.front() {
            let Some(ts) = front.timestamp else {
                break;
            };
            if now.duration_since(ts).unwrap_or_default() > limit {
                self.pop_front();
            } else {
                break;
            }
        }
    }

    fn contains(&self, digest: &[u8; 32]) -> bool {
        self.counts.contains_key(digest)
    }

    fn insert(&mut self, digest: [u8; 32], timestamp: Option<SystemTime>) -> Result<(), Error> {
        if let Some(limit) = self.max_frames {
            while self.entries.len() >= limit {
                self.pop_front();
            }
        }
        if self.entries.len() >= self.hard_limit {
            return Err(Error::DedupWindowLimit {
                limit: self.hard_limit,
            });
        }
        self.entries.push_back(WindowEntry { digest, timestamp });
        *self.counts.entry(digest).or_insert(0) += 1;
        Ok(())
    }

    fn pop_front(&mut self) {
        if let Some(entry) = self.entries.pop_front()
            && let Some(count) = self.counts.get_mut(&entry.digest)
        {
            if *count <= 1 {
                self.counts.remove(&entry.digest);
            } else {
                *count -= 1;
            }
        }
    }
}

fn frame_digest(frame: &Frame, ignore_leading: usize, ignore_trailing: usize) -> [u8; 32] {
    let bytes = frame.bytes();
    let start = ignore_leading.min(bytes.len());
    let end = bytes.len().saturating_sub(ignore_trailing).max(start);
    let mut hasher = Sha256::new();
    hasher.update(frame.link_type.0.to_be_bytes());
    hasher.update(frame.original_length().to_be_bytes());
    hasher.update(&bytes[start..end]);
    hasher.finalize().into()
}

/// Streams frames from `reader` into a PCAPNG writer at `destination`, dropping
/// duplicate frames within a bounded rolling window while preserving packet order.
///
/// `should_dedup` selects which frames participate in deduplication; frames for
/// which it returns `false` are written through unchanged.
pub fn dedup<R, W, F>(
    reader: &mut Reader<R>,
    destination: W,
    pcapng_options: PcapNgOptions,
    options: DedupOptions,
    mut should_dedup: F,
) -> Result<(W, DedupReport), Error>
where
    R: Read,
    W: Write,
    F: FnMut(u64, &Frame) -> Result<bool, BoundaryError>,
{
    options.validate()?;
    let mut budget = Budget::new(options.stream_limits)?;
    reader.refuse_declared_fcs()?;

    let (section, mut endianness) = match reader.header() {
        CaptureHeader::PcapNg(section) => {
            section
                .options
                .iter()
                .try_for_each(|option| validate_copyable_option(option.code))?;
            (Some(section), section.endianness)
        }
        CaptureHeader::Pcap(_) => (None, Endianness::Little),
    };
    let mut output = Writer::pcapng_with_section(destination, pcapng_options, section)?;
    let mut report = DedupReport::default();

    if matches!(reader.header(), CaptureHeader::Pcap(_)) {
        for interface in reader.interfaces() {
            output.add_interface_description_with_options(interface.clone(), &[])?;
            report.interfaces += 1;
        }
    }

    let mut window = DedupWindow::new(&options);
    let mut last_timestamp: Option<SystemTime> = None;

    while let Some(record) = reader.next_record()? {
        match record.kind {
            RecordKind::Metadata(block) => {
                report.source_metadata_records += 1;
                match block {
                    MetadataBlockKind::Section(header) => {
                        header
                            .options
                            .iter()
                            .try_for_each(|option| validate_copyable_option(option.code))?;
                        endianness = header.endianness;
                        output.start_section_with(Some(&header))?;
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
                        output.copy_interface_block(interface, &record.raw)?;
                        report.interfaces += 1;
                    }
                    MetadataBlockKind::NameResolution { .. } => {
                        validate_metadata_options(&record.raw, endianness, true)?;
                        output.copy_metadata_block(&record.raw)?;
                    }
                    MetadataBlockKind::InterfaceStatistics { .. } => {
                        validate_metadata_options(&record.raw, endianness, false)?;
                        output.copy_metadata_block(&record.raw)?;
                    }
                    MetadataBlockKind::DecryptionSecrets { .. } => {
                        output.copy_metadata_block(&record.raw)?;
                    }
                    MetadataBlockKind::Custom {
                        block_type: PCAPNG_CUSTOM_BLOCK,
                        ..
                    } => {
                        if record.raw.len() < 16 {
                            return Err(Error::TransformMetadata("malformed PCAPNG custom block"));
                        }
                        output.copy_metadata_block(&record.raw)?;
                    }
                    MetadataBlockKind::Custom { .. } | MetadataBlockKind::Unknown { .. } => {
                        return Err(Error::TransformMetadata("unsupported PCAPNG block"));
                    }
                }
            }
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

                let in_scope =
                    should_dedup(frame_number, &frame).map_err(|source| Error::Predicate {
                        number: frame_number,
                        source,
                    })?;

                if in_scope {
                    let timestamp = if options.window_duration.is_some() {
                        let ts = frame.timestamp.ok_or(Error::DedupTimestampUnavailable {
                            frame: frame_number,
                        })?;
                        if let Some(previous) = last_timestamp
                            && ts < previous
                        {
                            return Err(Error::DedupClockRegression {
                                frame: frame_number,
                            });
                        }
                        last_timestamp = Some(ts);
                        window.evict_expired(ts);
                        Some(ts)
                    } else {
                        frame.timestamp
                    };

                    let digest =
                        frame_digest(&frame, options.ignore_bytes, options.ignore_trailing_bytes);
                    if window.contains(&digest) {
                        report.frames_removed += 1;
                        report.captured_bytes_removed = report
                            .captured_bytes_removed
                            .saturating_add(frame.captured_length() as u64);
                        if options.window_frames.is_some() {
                            window.insert(digest, timestamp)?;
                        }
                        continue;
                    }
                    window.insert(digest, timestamp)?;
                }

                let (base, _) = output.pcapng_section()?;
                frame.interface = Some(base + interface_id.unwrap_or(0));
                match block {
                    PacketBlockKind::Simple => output.write_simple_frame(&frame)?,
                    PacketBlockKind::Enhanced | PacketBlockKind::Obsolete => {
                        packet_options
                            .iter()
                            .try_for_each(|option| validate_copyable_option(option.code))?;
                        output.write_mapped_frame(&frame, &frame, &record.raw, false)?;
                    }
                    PacketBlockKind::Classic => {
                        output.write_frame(&frame)?;
                    }
                }
                report.frames_kept += 1;
                report.captured_bytes_written = report
                    .captured_bytes_written
                    .saturating_add(frame.captured_length() as u64);
            }
        }
    }

    output.flush()?;
    Ok((output.into_inner(), report))
}
