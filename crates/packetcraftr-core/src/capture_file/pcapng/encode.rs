// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, Write};

use crate::frame::{Direction, Frame};

use crate::capture_file::{
    error::Error,
    format::Endianness,
    header::Interface,
    wire::{
        DEFAULT_TIMESTAMP_RESOLUTION, PCAPNG_BYTE_ORDER_MAGIC, PCAPNG_DECRYPTION_SECRETS_BLOCK,
        PCAPNG_ENHANCED_PACKET_BLOCK, PCAPNG_INTERFACE_DESCRIPTION_BLOCK, PCAPNG_OPTION_END,
        PCAPNG_OPTION_EPB_FLAGS, PCAPNG_OPTION_IF_TSOFFSET, PCAPNG_OPTION_IF_TSRESOL,
        PCAPNG_SECTION_HEADER_BLOCK, PCAPNG_SIMPLE_PACKET_BLOCK, WRITER_TIMESTAMP_RESOLUTION,
        align_to_u32, usize_to_u32_limit, validate_timestamp_resolution, write_all_parts,
        write_i64, write_padding, write_u16, write_u32,
    },
};

#[derive(Clone, Debug)]
pub(in crate::capture_file) struct InterfacePlan {
    pub id: u32,
    pub description: Interface,
    pub requires_description_block: bool,
}

impl InterfacePlan {
    pub(in crate::capture_file) fn description_block_length(&self) -> usize {
        if self.requires_description_block {
            interface_description_base_length(&self.description)
        } else {
            0
        }
    }
}

pub(in crate::capture_file) fn interface_description_base_length(description: &Interface) -> usize {
    24 + 8 * usize::from(description.timestamp_resolution != DEFAULT_TIMESTAMP_RESOLUTION)
        + 12 * usize::from(description.timestamp_offset != 0)
}

pub(in crate::capture_file) fn write_section_header<W: Write>(
    writer: &mut W,
    endianness: Endianness,
) -> Result<(), Error> {
    write_u32(writer, endianness, PCAPNG_SECTION_HEADER_BLOCK)?;
    write_u32(writer, endianness, 28)?;
    write_u32(writer, endianness, PCAPNG_BYTE_ORDER_MAGIC)?;
    write_u16(writer, endianness, 1)?;
    write_u16(writer, endianness, 0)?;
    write_i64(writer, endianness, -1)?;
    write_u32(writer, endianness, 28)?;
    Ok(())
}

pub(in crate::capture_file) fn write_interface_description<W: Write>(
    writer: &mut W,
    endianness: Endianness,
    description: &Interface,
    options: &[crate::capture_file::PcapNgOption],
    block_length: u32,
) -> Result<(), Error> {
    let resolution = (description.timestamp_resolution != DEFAULT_TIMESTAMP_RESOLUTION)
        .then(|| description.timestamp_resolution.to_tsresol())
        .transpose()?;
    write_u32(writer, endianness, PCAPNG_INTERFACE_DESCRIPTION_BLOCK)?;
    write_u32(writer, endianness, block_length)?;
    write_u16(writer, endianness, description.link_type.0 as u16)?;
    write_u16(writer, endianness, 0)?;
    write_u32(writer, endianness, description.snap_len)?;
    if let Some(resolution) = resolution {
        write_u16(writer, endianness, PCAPNG_OPTION_IF_TSRESOL)?;
        write_u16(writer, endianness, 1)?;
        writer.write_all(&[resolution, 0, 0, 0])?;
    }
    let timestamp_offset = description.timestamp_offset;
    if timestamp_offset != 0 {
        write_u16(writer, endianness, PCAPNG_OPTION_IF_TSOFFSET)?;
        write_u16(writer, endianness, 8)?;
        write_i64(writer, endianness, timestamp_offset)?;
    }
    for option in options {
        write_u16(writer, endianness, option.code)?;
        write_u16(writer, endianness, option.value.len() as u16)?;
        writer.write_all(&option.value)?;
        write_padding(writer, option.value.len() as u32)?;
    }
    write_u16(writer, endianness, PCAPNG_OPTION_END)?;
    write_u16(writer, endianness, 0)?;
    write_u32(writer, endianness, block_length)?;
    Ok(())
}

pub(in crate::capture_file) fn decryption_secrets_block_length(
    secrets_len: usize,
) -> Result<u32, Error> {
    let secrets_len = usize_to_u32_limit(secrets_len)?;
    let padded_len = align_to_u32(secrets_len)?;
    20_u32
        .checked_add(padded_len)
        .ok_or(Error::InvalidBlockLength { length: u32::MAX })
}

pub(in crate::capture_file) fn write_decryption_secrets_block<W: Write>(
    writer: &mut W,
    endianness: Endianness,
    secrets_type: u32,
    secrets: &[u8],
    block_length: u32,
) -> Result<(), Error> {
    let secrets_length = usize_to_u32_limit(secrets.len())?;
    let mut header = [0; 16];
    let mut fields = header.as_mut_slice();
    for value in [
        PCAPNG_DECRYPTION_SECRETS_BLOCK,
        block_length,
        secrets_type,
        secrets_length,
    ] {
        write_u32(&mut fields, endianness, value)?;
    }
    let mut tail = [0; 7];
    let mut fields = tail.as_mut_slice();
    write_padding(&mut fields, secrets_length)?;
    write_u32(&mut fields, endianness, block_length)?;
    let tail_length = 7 - fields.len();
    write_all_parts(
        writer,
        &mut [
            io::IoSlice::new(&header),
            io::IoSlice::new(secrets),
            io::IoSlice::new(&tail[..tail_length]),
        ],
    )?;
    Ok(())
}

pub(in crate::capture_file) fn write_enhanced_packet<W: Write>(
    writer: &mut W,
    endianness: Endianness,
    interface_id: u32,
    timestamp: u64,
    block_length: u32,
    frame: &Frame,
) -> Result<(), Error> {
    let mut header = [0; 28];
    let mut fields = header.as_mut_slice();
    // the EPB stores its 64-bit timestamp as two 32-bit halves
    let (timestamp_high, timestamp_low) = ((timestamp >> 32) as u32, timestamp as u32);
    for value in [
        PCAPNG_ENHANCED_PACKET_BLOCK,
        block_length,
        interface_id,
        timestamp_high,
        timestamp_low,
        frame.captured_length(),
        frame.original_length(),
    ] {
        write_u32(&mut fields, endianness, value)?;
    }

    // At most three padding bytes, twelve option bytes, and the block footer.
    let mut tail = [0; 3 + 12 + 4];
    let capacity = tail.len();
    let mut fields = tail.as_mut_slice();
    write_padding(&mut fields, frame.captured_length())?;

    if let Some(direction) = frame.direction {
        write_u16(&mut fields, endianness, PCAPNG_OPTION_EPB_FLAGS)?;
        write_u16(&mut fields, endianness, 4)?;
        let flags = match direction {
            Direction::Unknown => 0,
            Direction::Inbound => 1,
            Direction::Outbound => 2,
        };
        write_u32(&mut fields, endianness, flags)?;
        write_u16(&mut fields, endianness, PCAPNG_OPTION_END)?;
        write_u16(&mut fields, endianness, 0)?;
    }
    write_u32(&mut fields, endianness, block_length)?;
    let tail_length = capacity - fields.len();
    write_all_parts(
        writer,
        &mut [
            io::IoSlice::new(&header),
            io::IoSlice::new(frame.bytes()),
            io::IoSlice::new(&tail[..tail_length]),
        ],
    )?;
    Ok(())
}

pub(in crate::capture_file) fn write_mapped_packet(
    writer: &mut impl Write,
    endianness: Endianness,
    header: &[u8],
    options: &[u8],
    length: u32,
    frame: &Frame,
) -> Result<(), Error> {
    let mut lengths = [0; 12];
    let mut fields = lengths.as_mut_slice();
    for value in [frame.captured_length(), frame.original_length(), length] {
        write_u32(&mut fields, endianness, value)?;
    }
    let padding = (4 - frame.bytes().len() % 4) % 4;
    write_all_parts(
        writer,
        &mut [
            io::IoSlice::new(&header[..4]),
            io::IoSlice::new(&lengths[8..]),
            io::IoSlice::new(&header[8..20]),
            io::IoSlice::new(&lengths[..8]),
            io::IoSlice::new(frame.bytes()),
            io::IoSlice::new(&[0; 3][..padding]),
            io::IoSlice::new(options),
            io::IoSlice::new(&lengths[8..]),
        ],
    )?;
    Ok(())
}

pub(in crate::capture_file) fn write_simple_packet<W: Write>(
    writer: &mut W,
    endianness: Endianness,
    block_length: u32,
    frame: &Frame,
) -> Result<(), Error> {
    let mut header = [0; 12];
    let mut fields = header.as_mut_slice();
    for value in [
        PCAPNG_SIMPLE_PACKET_BLOCK,
        block_length,
        frame.original_length(),
    ] {
        write_u32(&mut fields, endianness, value)?;
    }

    let mut tail = [0; 7];
    let mut fields = tail.as_mut_slice();
    write_padding(&mut fields, frame.captured_length())?;
    write_u32(&mut fields, endianness, block_length)?;
    let tail_length = 7 - fields.len();
    write_all_parts(
        writer,
        &mut [
            io::IoSlice::new(&header),
            io::IoSlice::new(frame.bytes()),
            io::IoSlice::new(&tail[..tail_length]),
        ],
    )?;
    Ok(())
}

pub(in crate::capture_file) fn validate_new_interface(
    description: &Interface,
    existing_interfaces: &[Interface],
    max_size: usize,
    max_interfaces: usize,
) -> Result<u32, Error> {
    validate_timestamp_resolution(description.timestamp_resolution)?;
    let block_length = interface_description_base_length(description);
    if max_size < block_length {
        return Err(Error::SizeLimitExceeded {
            kind: "pcapng interface description",
            declared: block_length as u64,
            limit: max_size,
        });
    }
    let interface_id = next_interface_id(existing_interfaces, max_interfaces)?;

    if description.link_type.0 > u16::MAX as u32 {
        return Err(Error::LinkTypeOutOfRange {
            link_type: description.link_type.0,
        });
    }

    Ok(interface_id)
}

pub(in crate::capture_file) fn next_interface_id(
    existing_interfaces: &[Interface],
    max_interfaces: usize,
) -> Result<u32, Error> {
    if existing_interfaces.len() >= max_interfaces {
        return Err(Error::InterfaceLimit {
            limit: max_interfaces,
        });
    }
    u32::try_from(existing_interfaces.len()).map_err(|_| Error::InterfaceLimit {
        limit: max_interfaces.min(u32::MAX as usize),
    })
}

pub(in crate::capture_file) fn write_mapped_interface(
    writer: &mut impl Write,
    endianness: Endianness,
    raw: &[u8],
    snap_len: u32,
) -> Result<(), Error> {
    let mut bytes = [0; 4];
    write_u32(&mut bytes.as_mut_slice(), endianness, snap_len)?;
    write_all_parts(
        writer,
        &mut [
            io::IoSlice::new(&raw[..12]),
            io::IoSlice::new(&bytes),
            io::IoSlice::new(&raw[16..]),
        ],
    )?;
    Ok(())
}

pub(in crate::capture_file) fn select_interface(
    frame: &Frame,
    interfaces: &[Interface],
    section_base: u32,
    max_size: usize,
    max_interfaces: usize,
) -> Result<InterfacePlan, Error> {
    if let Some(interface_id) = frame.interface {
        let local_id = interface_id.checked_sub(section_base);
        let interface = local_id.and_then(|id| interfaces.get(id as usize)).ok_or(
            Error::UndefinedInterface {
                interface: interface_id,
                available: interfaces.len(),
            },
        )?;
        if interface.link_type != frame.link_type {
            return Err(Error::InterfaceLinkTypeMismatch {
                interface: interface_id,
                expected: interface.link_type.0,
                actual: frame.link_type.0,
            });
        }
        return Ok(InterfacePlan {
            id: interface_id - section_base,
            description: interface.clone(),
            requires_description_block: false,
        });
    }

    let mut matches = interfaces
        .iter()
        .enumerate()
        .filter(|(_, interface)| interface.link_type == frame.link_type);
    let Some((index, description)) = matches.next() else {
        let description = Interface {
            link_type: frame.link_type,
            snap_len: usize_to_u32_limit(max_size)?,
            timestamp_resolution: WRITER_TIMESTAMP_RESOLUTION,
            timestamp_offset: 0,
        };
        let id = validate_new_interface(&description, interfaces, max_size, max_interfaces)?;
        return Ok(InterfacePlan {
            id,
            description,
            requires_description_block: true,
        });
    };
    if matches.next().is_some() {
        return Err(Error::AmbiguousInterface {
            link_type: frame.link_type.0,
        });
    }
    // validate_new_interface refuses indexes above u32
    let id = index as u32;
    Ok(InterfacePlan {
        id,
        description: description.clone(),
        requires_description_block: false,
    })
}
