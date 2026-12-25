// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io;

use thiserror::Error;

use super::format::{Format, TimestampResolution};
use crate::error::{BoundaryError, Classification, Classified, Coordinate, Kind};

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("capture operation exceeded its duration budget: {actual:?} > {limit:?}")]
    DurationLimit {
        actual: std::time::Duration,
        limit: std::time::Duration,
    },
    #[error(transparent)]
    Cancelled(#[from] crate::budget::Cancelled),
    #[error("failed to allocate {requested} bytes for {kind}")]
    AllocationFailed {
        kind: &'static str,
        requested: usize,
    },
    #[error(transparent)]
    Frame(#[from] crate::frame::Error),
    #[error("capture I/O failed")]
    Io(#[from] io::Error),
    #[error("capture input is empty")]
    EmptyInput,
    #[error("unrecognized capture magic {magic:02x?}")]
    UnrecognizedFormat { magic: [u8; 4] },
    #[error("truncated {context}: expected {expected} bytes, found {actual}")]
    Truncated {
        context: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("unsupported {format} version {major}.{minor}")]
    UnsupportedVersion {
        format: Format,
        major: u16,
        minor: u16,
    },
    #[error("invalid {format} data: {reason}")]
    InvalidData {
        format: Format,
        reason: &'static str,
    },
    #[error("{kind} declares {declared} bytes, exceeding the configured limit of {limit}")]
    SizeLimitExceeded {
        kind: &'static str,
        declared: u64,
        limit: usize,
    },
    #[error("pcapng block has invalid length {length}")]
    InvalidBlockLength { length: u32 },
    #[error("pcapng block length footer {trailing} does not match header {leading}")]
    BlockLengthMismatch { leading: u32, trailing: u32 },
    #[error(
        "pcapng block of {block_length} bytes crosses the section boundary with {remaining} bytes remaining"
    )]
    BlockCrossesSectionBoundary { block_length: u32, remaining: u64 },
    #[error("pcapng section ended with {remaining} declared bytes remaining")]
    SectionEndedEarly { remaining: u64 },
    #[error("new pcapng section begins with {remaining} declared bytes remaining")]
    SectionHeaderBeforeBoundary { remaining: u64 },
    #[error("pcapng section has {remaining} bytes remaining, fewer than a complete block header")]
    SectionRemainderTooSmall { remaining: u64 },
    #[error("timestamp cannot be represented in {format}")]
    TimestampOutOfRange { format: Format },
    #[error("{format:?} output requires a timestamp, but this frame has none")]
    TimestampUnavailable { format: Format },
    #[error("timestamp fraction {fraction} is invalid for a denominator of {denominator}")]
    InvalidTimestampFraction { fraction: u32, denominator: u32 },
    #[error("link type {link_type} cannot be represented in a capture interface header")]
    LinkTypeOutOfRange { link_type: u32 },
    #[error("interface {interface} is not defined (the section has {available} interfaces)")]
    UndefinedInterface { interface: u32, available: usize },
    #[error("pcapng section exceeds the configured interface limit of {limit}")]
    InterfaceLimit { limit: usize },
    #[error("pcapng stream exceeds the configured retained-interface limit of {limit}")]
    TotalInterfaceLimit { limit: usize },
    #[error("pcapng stream exceeded {limit} metadata blocks before the next packet")]
    MetadataBlockLimit { limit: usize },
    #[error("pcapng stream exceeded {limit} metadata bytes before the next packet")]
    MetadataByteLimit { limit: usize },
    #[error("pcapng block exceeded {limit} options")]
    OptionLimit { limit: usize },
    #[error("frame link type {actual} does not match interface {interface} link type {expected}")]
    InterfaceLinkTypeMismatch {
        interface: u32,
        expected: u32,
        actual: u32,
    },
    #[error("more than one pcapng interface uses link type {link_type}; select one explicitly")]
    AmbiguousInterface { link_type: u32 },
    #[error("{field} metadata cannot be represented in {format}")]
    MetadataNotRepresentable { format: Format, field: &'static str },
    #[error("this operation requires {expected}, but the writer is configured for {actual}")]
    WrongWriterFormat { expected: Format, actual: Format },
    #[error("capture stream frame count {actual} exceeds the configured limit of {limit}")]
    FrameLimitExceeded { actual: u64, limit: u64 },
    #[error("capture stream payload bytes {actual} exceed the configured limit of {limit}")]
    StreamByteLimitExceeded { actual: u64, limit: u64 },
    #[error("invalid capture stream limit {field}={value}: must be non-zero")]
    InvalidLimit { field: &'static str, value: u64 },
    #[error("capture timestamp resolution {base}^{exponent} cannot be represented")]
    InvalidTimestampResolution { base: u8, exponent: u8 },
    #[error("selection failed at frame {number}")]
    Predicate {
        number: u64,
        #[source]
        source: BoundaryError,
    },
    #[error("capture frame {number} transformation failed")]
    Transform {
        number: u64,
        #[source]
        source: BoundaryError,
    },
    #[error("capture transformation cannot retain {0}")]
    TransformMetadata(&'static str),
    #[error("capture transformation changed frame {number} identity or time")]
    TransformIdentity { number: u64 },
    #[error(
        "capture merge requires 1..={maximum} sources with names of at most {} bytes",
        super::merge::MAX_SOURCE_NAME_BYTES
    )]
    MergeSources { maximum: usize },
    #[error("invalid capture merge option: {0}")]
    MergeOption(&'static str),
    #[error("merge source {input}, frame {frame} failed")]
    MergeSource {
        input: usize,
        frame: u64,
        #[source]
        source: Box<Self>,
    },
    #[error("merge source {input}, frame {frame} has a timestamp before its preceding frame")]
    MergeClockRegression { input: usize, frame: u64 },
    #[error("merge source {input} has unsupported metadata: {field}")]
    MergeMetadata { input: usize, field: &'static str },
    #[error("classic PCAP output needs one selected frame to choose its link type")]
    EmptyPcapNormalization,
    #[error("pcap cannot represent direction (frame {number} is marked inbound or outbound)")]
    PcapNormalizeDirection { number: u64 },
    #[error(
        "pcap cannot represent the source timestamp resolution {}; classic PCAP holds microseconds or nanoseconds",
        format_resolution(*resolution)
    )]
    PcapNormalizeTimestampResolution { resolution: TimestampResolution },
    #[error(
        "pcap holds one interface, but selected frames use interface {first_interface} (link type {first_link_type}) and interface {other_interface} (link type {other_link_type}) at frame {number}"
    )]
    PcapNormalizeInterfaceConflict {
        number: u64,
        first_interface: u32,
        first_link_type: u32,
        other_interface: u32,
        other_link_type: u32,
    },
    #[error("invalid capture split option: {0}")]
    SplitOption(&'static str),
    #[error("capture split exceeded the configured maximum of {limit} output files")]
    SplitFileLimit { limit: usize },
    #[error(
        "capture frame with file headers requires {required} bytes, exceeding split limit of {limit} bytes"
    )]
    SplitFrameTooLarge { required: u64, limit: u64 },
    #[error("interval split requires a timestamp on frame {frame}, but this frame has none")]
    SplitTimestampUnavailable { frame: u64 },
    #[error("interval split encountered a timestamp regression at frame {frame}")]
    SplitClockRegression { frame: u64 },
    #[error("capture split chunk {chunk} output failed")]
    SplitSink {
        chunk: usize,
        #[source]
        source: BoundaryError,
    },
    #[error("invalid capture dedup option: {0}")]
    DedupOption(&'static str),
    #[error("dedup rolling window exceeded its configured limit of {limit} entries")]
    DedupWindowLimit { limit: usize },
    #[error("time-window dedup requires a timestamp on frame {frame}, but this frame has none")]
    DedupTimestampUnavailable { frame: u64 },
    #[error("time-window dedup encountered a timestamp regression at frame {frame}")]
    DedupClockRegression { frame: u64 },
}

fn format_resolution(resolution: TimestampResolution) -> String {
    match resolution {
        TimestampResolution::Decimal(exponent) => format!("10^-{exponent} s"),
        TimestampResolution::Binary(exponent) => format!("2^-{exponent} s"),
    }
}

impl Classified for Error {
    fn classification(&self) -> Classification {
        match self {
            Self::DurationLimit { .. } => Classification::new(
                crate::error::Code::PolicyDurationLimit,
                Kind::Policy,
                Some("reduce input or raise the finite invocation duration"),
            ),
            Self::Cancelled(source) => source.classification(),
            Self::Predicate { source, .. }
            | Self::Transform { source, .. }
            | Self::SplitSink { source, .. } => source.classification(),
            Self::MergeSource { source, .. } => source.classification(),
            Self::TransformMetadata(_) => Classification::new(
                crate::error::Code::PacketCaptureTransformMetadata,
                Kind::Packet,
                None,
            ),
            Self::PcapNormalizeDirection { .. }
            | Self::PcapNormalizeTimestampResolution { .. }
            | Self::PcapNormalizeInterfaceConflict { .. } => Classification::new(
                crate::error::Code::PacketCaptureTransformMetadata,
                Kind::Packet,
                Some("use --output pcapng to keep capture metadata classic PCAP cannot carry"),
            ),
            Self::EmptyPcapNormalization => Classification::new(
                crate::error::Code::CliCaptureOption,
                Kind::Usage,
                Some("select at least one frame, or use --output pcapng for an empty capture"),
            ),
            Self::TransformIdentity { .. } => Classification::new(
                crate::error::Code::InternalCaptureTransformIdentity,
                Kind::Internal,
                None,
            ),
            Self::MergeSources { .. } => Classification::new(
                crate::error::Code::CliCaptureMergeSources,
                Kind::Usage,
                Some("select a bounded set of named capture sources"),
            ),
            Self::MergeClockRegression { .. } => Classification::new(
                crate::error::Code::PacketCaptureMergeOrder,
                Kind::Packet,
                Some("each merge input must already be ordered by timestamp"),
            ),
            Self::MergeMetadata { .. } => Classification::new(
                crate::error::Code::PacketCaptureMergeMetadata,
                Kind::Packet,
                Some(
                    "use faithful source-record export for metadata the normalized merge cannot preserve",
                ),
            ),
            Self::Io(source)
                if source
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<super::compression::Error>())
                    .is_some() =>
            {
                source
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<super::compression::Error>())
                    .expect("guarded compression error")
                    .classification()
            }
            Self::Io(_) => Classification::new(
                crate::error::Code::IoCaptureFile,
                Kind::Io,
                Some(
                    "inspect the capture input/output stream and retry from a known record boundary",
                ),
            ),
            Self::InvalidLimit { .. } => Classification::new(
                crate::error::Code::CliCaptureLimit,
                Kind::Usage,
                Some("use finite non-zero capture frame and byte limits"),
            ),
            Self::InvalidTimestampResolution { .. } => Classification::new(
                crate::error::Code::CliCaptureOption,
                Kind::Usage,
                Some("use a supported finite capture timestamp or replay timing option"),
            ),
            Self::MergeOption(_) => Classification::new(
                crate::error::Code::CliCaptureOption,
                Kind::Usage,
                Some("choose a supported merge order and a reorder window within the limit"),
            ),
            Self::SplitOption(_) => Classification::new(
                crate::error::Code::CliCaptureOption,
                Kind::Usage,
                Some("provide at least one positive split threshold and a valid file limit"),
            ),
            Self::DedupOption(_) => Classification::new(
                crate::error::Code::CliCaptureOption,
                Kind::Usage,
                Some("choose a positive dedup window within the supported limit"),
            ),
            Self::SplitTimestampUnavailable { .. } | Self::DedupTimestampUnavailable { .. } => {
                Classification::new(
                    crate::error::Code::PacketTimestampUnavailable,
                    Kind::Packet,
                    Some("time-based splitting and deduplication require timestamped frames"),
                )
            }
            Self::SplitClockRegression { .. } | Self::DedupClockRegression { .. } => {
                Classification::new(
                    crate::error::Code::PacketTimestamp,
                    Kind::Packet,
                    Some(
                        "order frames chronologically before using time-based splitting or deduplication",
                    ),
                )
            }
            Self::WrongWriterFormat { .. } => Classification::new(
                crate::error::Code::CliCaptureOption,
                Kind::Usage,
                Some("call the writer method that matches the writer's configured format"),
            ),
            Self::TimestampUnavailable { .. } => Classification::new(
                crate::error::Code::PacketTimestampUnavailable,
                Kind::Packet,
                Some("use a timestamped frame with generated capture writers"),
            ),
            Self::AllocationFailed { .. }
            | Self::SizeLimitExceeded { .. }
            | Self::InterfaceLimit { .. }
            | Self::TotalInterfaceLimit { .. }
            | Self::MetadataBlockLimit { .. }
            | Self::MetadataByteLimit { .. }
            | Self::OptionLimit { .. }
            | Self::FrameLimitExceeded { .. }
            | Self::StreamByteLimitExceeded { .. }
            | Self::SplitFileLimit { .. }
            | Self::SplitFrameTooLarge { .. }
            | Self::DedupWindowLimit { .. } => Classification::new(
                crate::error::Code::PolicyCaptureStreamLimit,
                Kind::Policy,
                Some(
                    "reduce the capture stream or deliberately raise its finite frame/byte budget",
                ),
            ),
            Self::Truncated {
                context:
                    "pcap packet header"
                    | "pcap packet data"
                    | "pcapng block header"
                    | "pcapng block"
                    | "pcapng byte-order magic"
                    | "pcapng section header",
                ..
            }
            | Self::SectionEndedEarly { .. } => Classification::new(
                crate::error::Code::PacketCaptureFile,
                Kind::Packet,
                Some(
                    "repair the truncated capture file, or retry with --allow-truncated to recover complete preceding records",
                ),
            ),
            _ => Classification::new(
                crate::error::Code::PacketCaptureFile,
                Kind::Packet,
                Some("repair the malformed or unrepresentable capture record before processing it"),
            ),
        }
    }

    fn context(&self) -> Option<Coordinate> {
        match self {
            Self::Predicate { number, .. }
            | Self::Transform { number, .. }
            | Self::TransformIdentity { number }
            | Self::PcapNormalizeDirection { number }
            | Self::PcapNormalizeInterfaceConflict { number, .. } => {
                Some(Coordinate::SourceFrame(*number))
            }
            Self::SplitTimestampUnavailable { frame }
            | Self::SplitClockRegression { frame }
            | Self::DedupTimestampUnavailable { frame }
            | Self::DedupClockRegression { frame } => Some(Coordinate::SourceFrame(*frame)),
            Self::SplitSink { source, .. } => source.context(),
            Self::MergeSource { source, .. } => source.context(),
            _ => None,
        }
    }

    /// A caller's `BoundaryError` carries a `causes` snapshot its source chain no longer holds.
    fn causes(&self) -> Vec<String> {
        match self {
            Self::Predicate { source, .. }
            | Self::Transform { source, .. }
            | Self::SplitSink { source, .. } => source.as_causes(),
            error => crate::error::source_chain(error),
        }
    }
}

crate::deadline_error_conversions!(Error);
