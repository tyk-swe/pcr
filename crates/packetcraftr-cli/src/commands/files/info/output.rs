// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::time::Duration;

use serde::Serialize;

use packetcraftr_core::capture_file;

use crate::output::capture::Compression;
use crate::output::envelope;
use crate::output::frame::Timestamp;
use crate::output::stream::StreamRecord;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ScanMode {
    Full,
    HeaderOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EntryStatus {
    Ok,
    Error,
}

impl EntryStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) enum CaptureFormat {
    #[serde(rename = "pcap")]
    Pcap,
    #[serde(rename = "pcapng")]
    PcapNg,
}

impl CaptureFormat {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::PcapNg => "pcapng",
        }
    }
}

impl From<capture_file::Format> for CaptureFormat {
    fn from(format: capture_file::Format) -> Self {
        match format {
            capture_file::Format::Pcap => Self::Pcap,
            capture_file::Format::PcapNg => Self::PcapNg,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Endianness {
    Little,
    Big,
}

impl Endianness {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Little => "little",
            Self::Big => "big",
        }
    }
}

impl From<capture_file::Endianness> for Endianness {
    fn from(endianness: capture_file::Endianness) -> Self {
        match endianness {
            capture_file::Endianness::Little => Self::Little,
            capture_file::Endianness::Big => Self::Big,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResolutionKind {
    Decimal,
    Binary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct TimestampResolution {
    pub kind: ResolutionKind,
    pub exponent: u8,
}

impl From<capture_file::TimestampResolution> for TimestampResolution {
    fn from(resolution: capture_file::TimestampResolution) -> Self {
        match resolution {
            capture_file::TimestampResolution::Decimal(exponent) => Self {
                kind: ResolutionKind::Decimal,
                exponent,
            },
            capture_file::TimestampResolution::Binary(exponent) => Self {
                kind: ResolutionKind::Binary,
                exponent,
            },
        }
    }
}

impl fmt::Display for TimestampResolution {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            ResolutionKind::Decimal => write!(formatter, "10^-{}", self.exponent),
            ResolutionKind::Binary => write!(formatter, "2^-{}", self.exponent),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct PcapNgOption {
    pub code: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_hex: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Section {
    pub index: u64,
    pub endianness: Endianness,
    pub version_major: u16,
    pub version_minor: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_application: Option<String>,
    pub comments: Vec<String>,
    pub options: Vec<PcapNgOption>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Interface {
    pub global_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_id: Option<u32>,
    pub link_type: u32,
    pub snap_length: u32,
    pub timestamp_resolution: TimestampResolution,
    pub timestamp_offset: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fcs_length_bits: Option<u8>,
    pub comments: Vec<String>,
    pub options: Vec<PcapNgOption>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct FileEntry {
    pub path: String,
    pub status: EntryStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<CaptureFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endianness: Option<Endianness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<Compression>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub captured_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_timestamp: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_timestamp: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<Duration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub average_packet_size: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_per_second: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_per_second: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict_time_order: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declares_fcs: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_comments: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<Section>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<Interface>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<envelope::Error>,
}

impl FileEntry {
    pub(crate) fn failed(path: String, error: envelope::Error) -> Self {
        Self {
            path,
            status: EntryStatus::Error,
            format: None,
            endianness: None,
            compression: None,
            file_size: None,
            sha256: None,
            packets: None,
            captured_bytes: None,
            original_bytes: None,
            first_timestamp: None,
            last_timestamp: None,
            duration: None,
            average_packet_size: None,
            packets_per_second: None,
            bytes_per_second: None,
            strict_time_order: None,
            declares_fcs: None,
            packet_comments: None,
            sections: Vec::new(),
            interfaces: Vec::new(),
            error: Some(error),
        }
    }

    pub(crate) fn all_comments(&self) -> Vec<&str> {
        let mut comments = Vec::new();
        for section in &self.sections {
            for comment in &section.comments {
                comments.push(comment.as_str());
            }
        }
        for interface in &self.interfaces {
            for comment in &interface.comments {
                comments.push(comment.as_str());
            }
        }
        comments
    }
}

impl StreamRecord for FileEntry {
    fn event_name(&self) -> &'static str {
        "file"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Summary {
    pub files_total: usize,
    pub files_succeeded: usize,
    pub files_failed: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Report {
    pub mode: ScanMode,
    pub files: Vec<FileEntry>,
    pub summary: Summary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Complete {
    pub mode: ScanMode,
    pub files_total: usize,
    pub files_succeeded: usize,
    pub files_failed: usize,
}
