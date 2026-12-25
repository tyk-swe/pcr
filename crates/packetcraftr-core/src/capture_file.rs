// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Capture files: portable streaming PCAP/PCAPNG I/O with optional gzip/Zstd support.

mod classic;
pub mod compression;
mod dedup;
mod error;
mod format;
mod header;
mod limits;
mod link_type;
mod map;
mod merge;
mod normalize;
mod pcapng;
mod reader;
mod record;
mod rewrite;
mod split;
mod wire;
mod writer;

pub use dedup::{
    DEFAULT_DEDUP_WINDOW_FRAMES, DedupOptions, DedupReport, MAX_DEDUP_WINDOW_FRAMES, dedup,
};
pub use error::Error;
pub use format::{Endianness, Format, PcapNgOptions, PcapOptions, TimestampResolution};
pub use header::{CaptureHeader, Interface, PcapHeader, PcapNgOption, Section};
pub use limits::{
    Budget, DEFAULT_MAX_INTERFACES_PER_SECTION, DEFAULT_MAX_METADATA_BLOCKS_PER_FRAME,
    DEFAULT_MAX_METADATA_BYTES_PER_FRAME, DEFAULT_MAX_OPTIONS_PER_BLOCK, DEFAULT_MAX_STREAM_BYTES,
    DEFAULT_MAX_STREAM_FRAMES, DEFAULT_MAX_TOTAL_INTERFACES, Limits, ReaderLimits,
    TruncationPolicy,
};
pub use map::{MapReport, map_frames_preserving_metadata, map_frames_without_metadata};
pub use merge::{
    MAX_MERGE_SOURCES, MAX_REORDER_FRAMES, MergeLimits, MergeOrder, MergeReport, MergeSource,
    MergedInterface, merge,
};
pub use normalize::{NormalizeOptions, NormalizeReport, normalize, normalize_with_secrets};
pub use reader::{Reader, TruncationNotice};
pub use record::{
    CaptureRecord, MetadataBlockKind, PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, PacketBlockKind, RecordKind,
    SourceTimestamp,
};
pub use rewrite::{
    RewriteReport, SelectionReport, rewrite, rewrite_with_secrets, select, select_with_secrets,
};
pub(crate) use rewrite::{write_copied_header, write_copied_record};
pub use split::{MAX_SPLIT_FILES, SplitChunk, SplitOptions, SplitReport, split};
pub use writer::Writer;
