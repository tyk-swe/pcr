// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use crate::command_options::{
    CompressionArgs, DecodeArgs, EpochBoundsArgs, FrameSelectionArgs, OfflineCaptureLimitsArgs,
    TreeArgs,
};
use crate::field_projection;

pub(crate) const AFTER_LONG_HELP: &str = r"Examples:
  packetcraftr files read capture.pcapng --max-frames 100
  packetcraftr --output ndjson files read - < capture.pcapng
  packetcraftr --output json files read capture.pcapng --field frame.number
  packetcraftr --output csv files read capture.pcapng --field ip.src --field ip.dst --field tcp.dstport
  packetcraftr files read capture.pcapng --filter 'tcp.flags.syn == 1 && !tcp.flags.ack' --dissect
  packetcraftr --output pcapng files read capture.pcapng --filter 'udp.port == 53' > dns.pcapng
  packetcraftr --output pcapng files read - --normalize --filter 'udp' < capture.pcap > selected.pcapng
  packetcraftr files read capture.pcapng --start-epoch 1700000000.5 --stop-epoch 1700000060
  packetcraftr files read capture.pcapng --frames 1-100,250,300- --every 5
  packetcraftr files read capture.pcapng --filter 'dns' --tree
  packetcraftr files read capture.pcapng --no-dissect

Selection (--start-epoch/--stop-epoch, --frames, --every, --filter) preserves
one-based source frame numbers; skipped frames still count toward --max-frames
and --max-bytes, and epoch bounds exclude untimestamped frames.

JSON requires at least one --field and returns a field projection. CSV requires
at least one --field and streams RFC 4180 rows with a header. NDJSON streams
frame records without --field and field rows with --field.
If no frames match --filter, JSON returns `rows_written: 0` and `rows: []`,
CSV emits only the header row, and NDJSON emits only a `complete` record,
with or without --field.

Non-capture output floors PCAPNG timestamps to whole nanoseconds before
converting to the platform's clock precision. Capture output rejects
sub-nanosecond timestamps.

Capture output preserves the input format unless --normalize is set. --normalize
writes matching physical frames into PCAPNG or a single-interface classic PCAP
(requiring one link type, timestamps, and no direction metadata),
discarding comments and unknown blocks/options while rejecting declared FCS.
Untimestamped PCAPNG frames may require additional sections.

See `packetcraftr reference topics filters` for the --filter language.";

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Select a registered field; repeat to preserve the requested column order.
    #[arg(long = "field", value_name = "PATH", conflicts_with_all = ["normalize", "dissect", "no_dissect", "tree"])]
    pub(crate) fields: Vec<String>,
    #[arg(long, default_value_t = field_projection::DEFAULT_MAX_BYTES, help = field_projection::MAX_BYTES_HELP)]
    pub(crate) max_projection_bytes: usize,

    #[command(flatten)]
    pub(crate) compression: CompressionArgs,

    /// Classic PCAP or PCAPNG input path; - reads redirected stdin.
    pub(crate) path: PathBuf,
    #[command(flatten)]
    pub(crate) limits: OfflineCaptureLimitsArgs,
    #[command(flatten)]
    pub(crate) epoch: EpochBoundsArgs,
    #[command(flatten)]
    pub(crate) selection: FrameSelectionArgs,
    /// Keep only frames matching a display filter.
    #[arg(long, value_name = "EXPR")]
    pub(crate) filter: Option<String>,
    /// Export a new PCAPNG or single-interface PCAP from physical frames, discarding source-only metadata.
    #[arg(long)]
    pub(crate) normalize: bool,
    /// Preserve PCAPNG Decryption Secrets Blocks when writing normalized PCAPNG output.
    #[arg(long, conflicts_with = "fields")]
    pub(crate) preserve_secrets: bool,
    /// Embed an NSS TLS key log file as a PCAPNG Decryption Secrets Block in PCAPNG output.
    #[arg(long, value_name = "PATH", conflicts_with = "fields")]
    pub(crate) inject_secrets: Option<PathBuf>,
    /// Extract embedded PCAPNG TLS key log Decryption Secrets Blocks to a file.
    #[arg(long, value_name = "PATH", conflicts_with = "fields")]
    pub(crate) extract_secrets: Option<PathBuf>,
    /// Include each frame's dissected layer stack in the output.
    #[arg(long, conflicts_with = "no_dissect")]
    pub(crate) dissect: bool,
    /// Skip protocol dissection in text output and print only frame metadata.
    #[arg(long, conflicts_with_all = ["dissect", "tree"])]
    pub(crate) no_dissect: bool,
    #[command(flatten)]
    pub(crate) tree: TreeArgs,
    #[command(flatten)]
    pub(crate) decode: DecodeArgs,
}
