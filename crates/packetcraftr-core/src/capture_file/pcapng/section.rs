// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Read;

use bytes::Bytes;

use super::options::parse_options;
use crate::capture_file::{
    error::Error,
    format::{Endianness, Format},
    header::PcapNgOption,
    reader::RecordError,
    wire::{
        decode_i64, decode_u16, decode_u32, read_exact_counted, read_exact_or_eof, read_exact_vec,
    },
};

#[derive(Clone)]
pub(in crate::capture_file) struct SectionHeader {
    pub endianness: Endianness,
    pub major: u16,
    pub minor: u16,
    pub length: Option<u64>,
    pub options: Vec<PcapNgOption>,
    pub block_length: usize,
    pub raw: Bytes,
}

pub(in crate::capture_file) fn read_pcapng_block_header<R: Read>(
    reader: &mut R,
) -> Result<Option<[u8; 8]>, Error> {
    let mut header = [0_u8; 8];
    if read_exact_or_eof(reader, &mut header, "pcapng block header")? {
        Ok(Some(header))
    } else {
        Ok(None)
    }
}

pub(in crate::capture_file) fn read_section_header_after_type<R: Read>(
    reader: &mut R,
    max_size: usize,
    max_options: usize,
    scratch: &mut Vec<u8>,
) -> Result<SectionHeader, Error> {
    let mut length = [0_u8; 4];
    read_exact_counted(reader, &mut length, "initial pcapng section header length")?;
    read_section_header_with_length(reader, length, max_size, max_options, None, scratch).map_err(
        |error| match error.into_error() {
            Error::Truncated {
                context: "pcapng byte-order magic",
                expected,
                actual,
            } => Error::Truncated {
                context: "initial pcapng byte-order magic",
                expected,
                actual,
            },
            Error::Truncated {
                context: "pcapng section header",
                expected,
                actual,
            } => Error::Truncated {
                context: "initial pcapng section header",
                expected,
                actual,
            },
            other => other,
        },
    )
}

pub(in crate::capture_file) fn read_section_header_with_length<R: Read>(
    reader: &mut R,
    raw_length: [u8; 4],
    max_size: usize,
    max_options: usize,
    metadata_budget: Option<(usize, usize)>,
    scratch: &mut Vec<u8>,
) -> Result<SectionHeader, RecordError> {
    let mut raw_bom = [0_u8; 4];
    read_exact_counted(reader, &mut raw_bom, "pcapng byte-order magic")
        .map_err(RecordError::from_io_read)?;
    let endianness = match raw_bom {
        [0x4d, 0x3c, 0x2b, 0x1a] => Endianness::Little,
        [0x1a, 0x2b, 0x3c, 0x4d] => Endianness::Big,
        _ => {
            return Err(Error::InvalidData {
                format: Format::PcapNg,
                reason: "invalid section byte-order magic",
            }
            .into());
        }
    };
    let block_length = decode_u32(endianness, &raw_length)?;
    validate_pcapng_block_length(block_length, max_size)?;
    let block_length_usize =
        usize::try_from(block_length).map_err(|_| Error::InvalidBlockLength {
            length: block_length,
        })?;
    if let Some((consumed, limit)) = metadata_budget
        && consumed
            .checked_add(block_length_usize)
            .is_none_or(|actual| actual > limit)
    {
        return Err(Error::MetadataByteLimit { limit }.into());
    }
    if block_length < 28 {
        return Err(Error::InvalidBlockLength {
            length: block_length,
        }
        .into());
    }

    // `block_length >= 28`, so `scratch` holds the 12 fixed bytes and the trailing length
    read_exact_vec(
        reader,
        scratch,
        block_length_usize - 12,
        "pcapng section header",
    )
    .map_err(RecordError::from_io_read)?;
    let (fields, footer) = scratch.split_at(scratch.len() - 4);
    let trailing_length = decode_u32(endianness, footer)?;
    if trailing_length != block_length {
        return Err(Error::BlockLengthMismatch {
            leading: block_length,
            trailing: trailing_length,
        }
        .into());
    }

    let major = decode_u16(endianness, &fields[0..2])?;
    let minor = decode_u16(endianness, &fields[2..4])?;
    if major != 1 || (minor != 0 && minor != 2) {
        return Err(Error::UnsupportedVersion {
            format: Format::PcapNg,
            major,
            minor,
        }
        .into());
    }
    let section_length = decode_i64(endianness, &fields[4..12])?;
    if section_length < -1 {
        return Err(Error::InvalidData {
            format: Format::PcapNg,
            reason: "section length is negative but is not the unknown-length sentinel",
        }
        .into());
    }
    if section_length >= 0 && section_length % 4 != 0 {
        return Err(Error::InvalidData {
            format: Format::PcapNg,
            reason: "section length is not a multiple of four",
        }
        .into());
    }
    let options = parse_options(
        &fields[12..],
        endianness,
        "pcapng section options",
        max_options,
    )?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(block_length_usize)
        .map_err(|_| Error::AllocationFailed {
            kind: "pcapng section header",
            requested: block_length_usize,
        })?;
    raw.extend_from_slice(&crate::capture_file::wire::PCAPNG_SECTION_HEADER);
    raw.extend_from_slice(&raw_length);
    raw.extend_from_slice(&raw_bom);
    raw.extend_from_slice(scratch);
    Ok(SectionHeader {
        endianness,
        major,
        minor,
        length: u64::try_from(section_length).ok(),
        options,
        block_length: block_length_usize,
        raw: Bytes::from(raw),
    })
}

pub(in crate::capture_file) fn validate_pcapng_block_length(
    length: u32,
    max_size: usize,
) -> Result<(), Error> {
    if length < 12 || !length.is_multiple_of(4) {
        return Err(Error::InvalidBlockLength { length });
    }
    if length as usize > max_size {
        return Err(Error::SizeLimitExceeded {
            kind: "pcapng block",
            declared: u64::from(length),
            limit: max_size,
        });
    }
    Ok(())
}

// validated section headers contain at least 28 bytes
pub(in crate::capture_file) fn write_selected_section(
    output: &mut impl std::io::Write,
    raw: &[u8],
) -> Result<(), Error> {
    output.write_all(&raw[..16])?;
    output.write_all(&[0xff; 8])?;
    output.write_all(&raw[24..])?;
    Ok(())
}

pub(in crate::capture_file) fn write_rewritten_section(
    output: &mut impl std::io::Write,
    raw: &[u8],
) -> Result<(), Error> {
    output.write_all(&raw[..14])?;
    output.write_all(&[0; 2])?;
    output.write_all(&[0xff; 8])?;
    output.write_all(&raw[24..])?;
    Ok(())
}
