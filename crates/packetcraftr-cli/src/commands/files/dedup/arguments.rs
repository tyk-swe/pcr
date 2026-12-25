// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use packetcraftr_core::capture_file::{DEFAULT_DEDUP_WINDOW_FRAMES, MAX_DEDUP_WINDOW_FRAMES};

use crate::command_options::{CompressionArgs, DecodeArgs, OfflineCaptureLimitsArgs};

pub(crate) const AFTER_LONG_HELP: &str = r"Remove duplicate packets within a bounded rolling packet or time window while
preserving original packet order. Output is staged atomically and existing
destinations are never overwritten.

When neither --window-frames nor --window-ms is specified, deduplication uses a
default rolling window of 5 frames (matching editcap -d).

Examples:
  packetcraftr files dedup tap.pcapng --write clean.pcapng
  packetcraftr files dedup tap.pcapng --write clean.pcapng --window-frames 10
  packetcraftr files dedup tap.pcapng --write clean.pcapng --window-ms 100
  packetcraftr files dedup tap.pcapng --write clean.pcapng --ignore-bytes 14 --filter 'ipv4'";

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Source capture; - reads redirected stdin. gzip and Zstd are detected.
    pub(crate) path: PathBuf,
    /// New PCAPNG destination. Existing files are never overwritten.
    #[arg(long)]
    pub(crate) write: PathBuf,
    /// Rolling packet-count window for duplicate detection (default 5 when
    /// --window-ms is unset; 1..=65536).
    #[arg(
        long,
        value_parser = clap::value_parser!(u64).range(1..=MAX_DEDUP_WINDOW_FRAMES as u64)
    )]
    pub(crate) window_frames: Option<u64>,
    /// Rolling timestamp-delta window for duplicate detection, in milliseconds.
    #[arg(long)]
    pub(crate) window_ms: Option<u64>,
    /// Ignore this many leading bytes when comparing frames for duplicates.
    #[arg(long, default_value_t = 0)]
    pub(crate) ignore_bytes: usize,
    /// Ignore this many trailing bytes when comparing frames for duplicates.
    #[arg(long, default_value_t = 0)]
    pub(crate) ignore_trailing_bytes: usize,
    /// Restrict deduplication to matching frames; unmatched frames are kept unchanged.
    #[arg(long)]
    pub(crate) filter: Option<String>,
    #[command(flatten)]
    pub(crate) compression: CompressionArgs,
    #[command(flatten)]
    pub(crate) decode: DecodeArgs,
    #[command(flatten)]
    pub(crate) limits: OfflineCaptureLimitsArgs,
}

impl Args {
    pub(crate) fn resolved_window_frames(&self) -> Option<usize> {
        match (self.window_frames, self.window_ms) {
            (Some(frames), _) => Some(usize::try_from(frames).unwrap_or(usize::MAX)),
            (None, None) => Some(DEFAULT_DEDUP_WINDOW_FRAMES),
            (None, Some(_)) => None,
        }
    }
}
