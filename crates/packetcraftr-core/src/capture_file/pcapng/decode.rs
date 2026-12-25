// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Read;

use super::section::{SectionHeader, read_pcapng_block_header, read_section_header_with_length};
use crate::capture_file::{
    error::Error,
    format::{Endianness, Format},
    header::{Interface, Section},
    limits::{MetadataRun, ReaderLimits},
    pcapng::packet::PacketRead,
    reader::RecordError,
    record::{CaptureRecord, MetadataBlockKind, RecordKind},
    wire::{PCAPNG_SECTION_HEADER, Subnanosecond},
};

mod framing;
mod record;

pub(in crate::capture_file) struct PcapNgState {
    endianness: Endianness,
    interface_base: u32,
    section_index: u64,
    remaining_in_section: Option<u64>,
    metadata: MetadataRun,
}

impl PcapNgState {
    pub(in crate::capture_file) fn new(header: SectionHeader) -> Self {
        Self {
            endianness: header.endianness,
            interface_base: 0,
            section_index: 0,
            remaining_in_section: header.length,
            metadata: MetadataRun::default(),
        }
    }

    pub(in crate::capture_file) fn endianness(&self) -> Endianness {
        self.endianness
    }

    fn section_interfaces<'a>(&self, all_interfaces: &'a [Interface]) -> &'a [Interface] {
        all_interfaces
            .get(self.interface_base as usize..)
            .unwrap_or_default()
    }

    fn start_section(
        &mut self,
        header: &SectionHeader,
        all_interfaces: &[Interface],
        max_interfaces: usize,
    ) -> Result<(), Error> {
        self.interface_base =
            u32::try_from(all_interfaces.len()).map_err(|_| Error::InterfaceLimit {
                limit: max_interfaces,
            })?;
        self.section_index = self
            .section_index
            .checked_add(1)
            .ok_or(Error::InterfaceLimit {
                limit: max_interfaces,
            })?;
        self.endianness = header.endianness;
        self.remaining_in_section = header.length;
        Ok(())
    }

    fn commit_block(&mut self, block_length: u32) {
        if let Some(remaining) = &mut self.remaining_in_section {
            *remaining = remaining.saturating_sub(u64::from(block_length));
        }
    }

    fn account_metadata(&mut self, length: usize, limits: &ReaderLimits) -> Result<(), Error> {
        self.metadata = self.metadata.after(length, *limits)?;
        Ok(())
    }

    fn reset_metadata(&mut self) {
        self.metadata = MetadataRun::default();
    }

    fn add_interface(
        &self,
        all_interfaces: &mut Vec<Interface>,
        description: Interface,
        limits: &ReaderLimits,
    ) -> Result<u32, Error> {
        if self.section_interfaces(all_interfaces).len() >= limits.max_interfaces_per_section {
            return Err(Error::InterfaceLimit {
                limit: limits.max_interfaces_per_section,
            });
        }
        if all_interfaces.len() >= limits.max_total_interfaces {
            return Err(Error::TotalInterfaceLimit {
                limit: limits.max_total_interfaces,
            });
        }
        let global_id =
            u32::try_from(all_interfaces.len()).map_err(|_| Error::TotalInterfaceLimit {
                limit: limits.max_total_interfaces,
            })?;
        all_interfaces.push(description);
        Ok(global_id)
    }
}

fn read_section_record<R: Read>(
    reader: &mut R,
    raw_header: [u8; 8],
    state: &mut PcapNgState,
    all_interfaces: &[Interface],
    limits: &ReaderLimits,
    scratch: &mut Vec<u8>,
) -> Result<CaptureRecord, RecordError> {
    if let Some(remaining) = state
        .remaining_in_section
        .filter(|remaining| *remaining != 0)
    {
        return Err(Error::SectionHeaderBeforeBoundary { remaining }.into());
    }
    let header = read_section_header_with_length(
        reader,
        raw_header[4..8].try_into().expect("four-byte slice"),
        limits.max_size,
        limits.max_options_per_block,
        Some((state.metadata.bytes(), limits.max_metadata_bytes_per_frame)),
        scratch,
    )?;
    state.account_metadata(header.block_length, limits)?;
    state.start_section(&header, all_interfaces, limits.max_interfaces_per_section)?;
    Ok(CaptureRecord {
        kind: RecordKind::Metadata(MetadataBlockKind::Section(Section {
            index: state.section_index,
            endianness: header.endianness,
            major: header.major,
            minor: header.minor,
            length: header.length,
            options: header.options,
            raw: header.raw.clone(),
        })),
        frame: None,
        timestamp: None,
        packet_declares_fcs: false,
        format: Format::PcapNg,
        raw: header.raw,
    })
}

pub(in crate::capture_file) fn read_next_pcapng_record<R: Read>(
    reader: &mut R,
    state: &mut PcapNgState,
    all_interfaces: &mut Vec<Interface>,
    limits: &ReaderLimits,
    scratch: &mut Vec<u8>,
    read: PacketRead,
) -> Result<Option<CaptureRecord>, RecordError> {
    let remaining_in_section = state.remaining_in_section;
    if let Some(remaining) = remaining_in_section
        && remaining != 0
        && remaining < 12
    {
        return Err(Error::SectionRemainderTooSmall { remaining }.into());
    }
    let Some(raw_header) = read_pcapng_block_header(reader).map_err(RecordError::from_io_read)?
    else {
        if let Some(remaining) = remaining_in_section.filter(|remaining| *remaining != 0) {
            return Err(RecordError::SectionEndedEarly { remaining });
        }
        return Ok(None);
    };

    if raw_header[..4] == PCAPNG_SECTION_HEADER {
        return read_section_record(reader, raw_header, state, all_interfaces, limits, scratch)
            .map(Some);
    }
    let block = framing::read(reader, raw_header, state, limits)?;
    Ok(Some(record::decode(
        block,
        state,
        all_interfaces,
        limits,
        read,
    )?))
}

pub(in crate::capture_file) fn read_next_initial_pcapng_metadata_record<R: Read>(
    reader: &mut R,
    state: &mut PcapNgState,
    all_interfaces: &mut Vec<Interface>,
    limits: &ReaderLimits,
) -> Result<Option<CaptureRecord>, RecordError> {
    let remaining_in_section = state.remaining_in_section;
    if remaining_in_section == Some(0) {
        return Ok(None);
    }
    if let Some(remaining) = remaining_in_section
        && remaining < 12
    {
        return Err(Error::SectionRemainderTooSmall { remaining }.into());
    }
    let Some(raw_header) = read_pcapng_block_header(reader).map_err(RecordError::from_io_read)?
    else {
        if let Some(remaining) = remaining_in_section.filter(|remaining| *remaining != 0) {
            return Err(RecordError::SectionEndedEarly { remaining });
        }
        return Ok(None);
    };
    if raw_header[..4] == PCAPNG_SECTION_HEADER {
        if let Some(remaining) = remaining_in_section.filter(|remaining| *remaining != 0) {
            return Err(Error::SectionHeaderBeforeBoundary { remaining }.into());
        }
        return Ok(None);
    }
    let block_type = crate::capture_file::wire::decode_u32(state.endianness, &raw_header[..4])?;
    if framing::packet_block_kind(block_type).is_some() {
        return Ok(None);
    }
    let block = framing::read(reader, raw_header, state, limits)?;
    Ok(Some(record::decode(
        block,
        state,
        all_interfaces,
        limits,
        PacketRead::Record(Subnanosecond::Reject),
    )?))
}
