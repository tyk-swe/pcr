// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded capture records and the kind metadata each retains.

use std::fmt;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use super::format::Format;
use super::header::{Interface, PcapNgOption, Section};
pub use super::wire::SourceTimestamp;

/// Packet-block representation retained by one [`CaptureRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketBlockKind {
    Classic,
    Enhanced,
    Simple,
    Obsolete,
}

/// PCAPNG Decryption Secrets Block secrets type for NSS TLS Key Log (`"TLSK"`).
pub const PCAPNG_SECRETS_TYPE_TLS_KEY_LOG: u32 = super::wire::PCAPNG_SECRETS_TYPE_TLS_KEY_LOG;

/// Metadata-block representation retained by one [`CaptureRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataBlockKind {
    Section(Section),
    InterfaceDescription {
        section: u64,
        local_id: u32,
        global_id: u32,
        interface: Interface,
        options: Vec<PcapNgOption>,
    },
    NameResolution {
        section: u64,
    },
    InterfaceStatistics {
        section: u64,
        interface_id: u32,
    },
    DecryptionSecrets {
        section: u64,
        secrets_type: u32,
        secrets_length: u32,
    },
    Custom {
        section: u64,
        block_type: u32,
    },
    Unknown {
        section: u64,
        block_type: u32,
    },
}

/// Kind and source location of one capture record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Packet {
        block: PacketBlockKind,
        section: Option<u64>,
        interface_id: Option<u32>,
        options: Vec<PcapNgOption>,
    },
    Metadata(MetadataBlockKind),
}

/// One bounded source record, including its validated raw representation.
#[derive(Clone, PartialEq, Eq)]
pub struct CaptureRecord {
    pub kind: RecordKind,
    pub frame: Option<crate::frame::Frame>,
    pub(super) timestamp: Option<SourceTimestamp>,
    pub(super) packet_declares_fcs: bool,
    pub(super) format: Format,
    pub(super) raw: Bytes,
}

impl fmt::Debug for CaptureRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("CaptureRecord");
        s.field("kind", &self.kind)
            .field("frame", &self.frame)
            .field("timestamp", &self.timestamp)
            .field("packet_declares_fcs", &self.packet_declares_fcs)
            .field("format", &self.format);
        if matches!(
            self.kind,
            RecordKind::Metadata(MetadataBlockKind::DecryptionSecrets { .. })
        ) {
            s.field("raw", &format_args!("[redacted; {} bytes]", self.raw.len()));
        } else {
            s.field("raw", &self.raw);
        }
        s.finish()
    }
}

impl CaptureRecord {
    pub fn format(&self) -> Format {
        self.format
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }
    /// Exact source packet timestamp at the interface's native tick resolution, if timestamped.
    pub fn source_timestamp(&self) -> Option<SourceTimestamp> {
        self.timestamp
    }

    /// Returns `(secrets_type, secrets_data)` when this record is a validated
    /// PCAPNG Decryption Secrets Block.
    #[must_use]
    pub fn decryption_secrets(&self) -> Option<(u32, &[u8])> {
        let RecordKind::Metadata(MetadataBlockKind::DecryptionSecrets {
            secrets_type,
            secrets_length,
            ..
        }) = self.kind
        else {
            return None;
        };
        let end = 16usize.checked_add(secrets_length as usize)?;
        let data = self.raw.get(16..end)?;
        Some((secrets_type, data))
    }
}
