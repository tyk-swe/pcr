// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Read;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;

use crate::frame::{Frame, Lengths, LinkType};

use crate::capture_file::error::Error;
use crate::capture_file::format::{Endianness, Format, TimestampPrecision, TimestampResolution};
use crate::capture_file::header::{Interface, PcapHeader};
use crate::capture_file::reader::RecordError;
use crate::capture_file::record::{CaptureRecord, PacketBlockKind, RecordKind};
use crate::capture_file::wire::{
    PCAP_GLOBAL_HEADER_LEN, PCAP_RECORD_HEADER_LEN, SourceTimestamp, decode_u16, decode_u32,
    read_exact_append, read_exact_counted, read_exact_or_eof, validate_declared_lengths,
};

use super::encode;

pub(in crate::capture_file) struct PcapState {
    endianness: Endianness,
    precision: TimestampPrecision,
    snap_len: u32,
    link_type: LinkType,
}

impl PcapState {
    pub(in crate::capture_file) fn endianness(&self) -> Endianness {
        self.endianness
    }

    pub(in crate::capture_file) fn interface(&self) -> Interface {
        Interface {
            link_type: self.link_type,
            snap_len: self.snap_len,
            timestamp_resolution: self.timestamp_resolution(),
            timestamp_offset: 0,
        }
    }

    fn timestamp_resolution(&self) -> TimestampResolution {
        match self.precision {
            TimestampPrecision::Microseconds => TimestampResolution::Decimal(6),
            TimestampPrecision::Nanoseconds => TimestampResolution::Decimal(9),
        }
    }
}

pub(in crate::capture_file) fn pcap_layout(
    magic: [u8; 4],
) -> Option<(Endianness, TimestampPrecision)> {
    [Endianness::Little, Endianness::Big]
        .into_iter()
        .flat_map(|endianness| {
            [
                TimestampPrecision::Microseconds,
                TimestampPrecision::Nanoseconds,
            ]
            .map(|precision| (endianness, precision))
        })
        .find(|&(endianness, precision)| encode::magic(endianness, precision) == magic)
}

pub(in crate::capture_file) fn read_pcap_header<R: Read>(
    reader: &mut R,
    magic: [u8; 4],
    endianness: Endianness,
    precision: TimestampPrecision,
) -> Result<(PcapState, PcapHeader), Error> {
    let mut remaining = [0_u8; PCAP_GLOBAL_HEADER_LEN - 4];
    read_exact_counted(reader, &mut remaining, "pcap global header")?;
    let major = decode_u16(endianness, &remaining[0..2])?;
    let minor = decode_u16(endianness, &remaining[2..4])?;
    if (major, minor) != (2, 4) {
        return Err(Error::UnsupportedVersion {
            format: Format::Pcap,
            major,
            minor,
        });
    }
    let snap_len = decode_u32(endianness, &remaining[12..16])?;
    if snap_len == 0 {
        return Err(Error::InvalidData {
            format: Format::Pcap,
            reason: "snapshot length must be non-zero",
        });
    }
    // The low 16 bits are the LINKTYPE; the high bits may carry standardized FCS metadata.
    let network_word = decode_u32(endianness, &remaining[16..20])?;
    let link_type = LinkType(network_word & 0xffff);
    let mut raw = Vec::with_capacity(PCAP_GLOBAL_HEADER_LEN);
    raw.extend_from_slice(&magic);
    raw.extend_from_slice(&remaining);
    let state = PcapState {
        endianness,
        precision,
        snap_len,
        link_type,
    };
    let header = PcapHeader {
        endianness,
        timestamp_resolution: state.timestamp_resolution(),
        snap_len,
        network: network_word,
        raw: Bytes::from(raw),
    };
    Ok((state, header))
}

pub(in crate::capture_file) fn read_next_pcap_record<R: Read>(
    reader: &mut R,
    state: &PcapState,
    max_size: usize,
) -> Result<Option<CaptureRecord>, RecordError> {
    let PcapState {
        endianness,
        precision,
        snap_len,
        link_type,
    } = *state;
    let mut header = [0_u8; PCAP_RECORD_HEADER_LEN];
    if !read_exact_or_eof(reader, &mut header, "pcap packet header")
        .map_err(RecordError::from_io_read)?
    {
        return Ok(None);
    }

    let seconds = decode_u32(endianness, &header[0..4])?;
    let fraction = decode_u32(endianness, &header[4..8])?;
    let captured_length = decode_u32(endianness, &header[8..12])?;
    let original_length = decode_u32(endianness, &header[12..16])?;
    let denominator = match precision {
        TimestampPrecision::Microseconds => 1_000_000,
        TimestampPrecision::Nanoseconds => 1_000_000_000,
    };
    if fraction >= denominator {
        return Err(Error::InvalidTimestampFraction {
            fraction,
            denominator,
        }
        .into());
    }
    validate_declared_lengths(captured_length, original_length, max_size, "pcap packet")?;
    if captured_length > snap_len {
        return Err(Error::InvalidData {
            format: Format::Pcap,
            reason: "captured packet exceeds the file snap length",
        }
        .into());
    }

    // One buffer holds the record as read; the frame shares its packet bytes.
    let record_length = PCAP_RECORD_HEADER_LEN.saturating_add(captured_length as usize);
    let mut raw = Vec::new();
    raw.try_reserve_exact(record_length)
        .map_err(|_| Error::AllocationFailed {
            kind: "pcap packet data",
            requested: record_length,
        })?;
    raw.extend_from_slice(&header);
    read_exact_append(
        reader,
        &mut raw,
        captured_length as usize,
        "pcap packet data",
    )
    .map_err(RecordError::from_io_read)?;
    let raw = Bytes::from(raw);
    // the microsecond fraction is rejected above unless it is below 1_000_000, so scaling it by 1_000 stays within u32
    let nanoseconds = match precision {
        TimestampPrecision::Microseconds => fraction * 1_000,
        TimestampPrecision::Nanoseconds => fraction,
    };
    let timestamp = UNIX_EPOCH
        .checked_add(Duration::new(u64::from(seconds), nanoseconds))
        .ok_or(Error::TimestampOutOfRange {
            format: Format::Pcap,
        })?;

    let frame = Frame::try_with_optional_timestamp(
        Some(timestamp),
        link_type,
        Lengths {
            captured: captured_length,
            original: original_length,
        },
        raw.slice(PCAP_RECORD_HEADER_LEN..),
    )
    .map_err(Error::from)?;
    Ok(Some(CaptureRecord {
        kind: RecordKind::Packet {
            block: PacketBlockKind::Classic,
            section: None,
            interface_id: None,
            options: Vec::new(),
        },
        frame: Some(frame),
        timestamp: Some(SourceTimestamp::from_unix_nanos(
            i128::from(seconds),
            nanoseconds,
        )),
        packet_declares_fcs: false,
        format: Format::Pcap,
        raw,
    }))
}
