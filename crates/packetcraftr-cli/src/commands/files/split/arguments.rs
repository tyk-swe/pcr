// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use packetcraftr_core::capture_file::MAX_SPLIT_FILES;

use crate::command_options::{CompressionArgs, OfflineCaptureLimitsArgs};

pub(crate) const AFTER_LONG_HELP: &str = r"Split a PCAP or PCAPNG capture into numbered standalone capture files using one
or more thresholds (--packets, --bytes, --interval-ms). Output files are named
<stem>.000001.<ext> and staged without overwriting existing paths.

Examples:
  packetcraftr files split trace.pcapng --write chunk.pcapng --packets 10000
  packetcraftr files split trace.pcapng --write chunk.pcapng --interval-ms 60000
  packetcraftr files split trace.pcap --write chunk.pcap --bytes 1048576 --compression zstd";

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Source capture; - reads redirected stdin. gzip and Zstd are detected.
    pub(crate) path: PathBuf,
    /// Base destination path for numbered output files (e.g. chunk.pcapng ->
    /// chunk.000001.pcapng). Existing files are never overwritten.
    #[arg(long)]
    pub(crate) write: PathBuf,
    /// Maximum frames per output file.
    #[arg(long)]
    pub(crate) packets: Option<u64>,
    /// Maximum uncompressed capture bytes per output file.
    #[arg(long)]
    pub(crate) bytes: Option<u64>,
    /// Maximum packet timestamp span per output file, in milliseconds.
    #[arg(long)]
    pub(crate) interval_ms: Option<u64>,
    /// Maximum number of output files to create (1..=65536).
    #[arg(
        long,
        value_parser = clap::value_parser!(u64).range(1..=MAX_SPLIT_FILES as u64)
    )]
    pub(crate) max_files: Option<u64>,
    #[command(flatten)]
    pub(crate) compression: CompressionArgs,
    #[command(flatten)]
    pub(crate) limits: OfflineCaptureLimitsArgs,
}
