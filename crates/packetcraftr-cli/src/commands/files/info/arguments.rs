// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use crate::command_options::OfflineCaptureLimitsArgs;

pub(crate) const AFTER_LONG_HELP: &str = r"Inspect capture file metadata without protocol dissection.

Reads container headers, compression, file size, interfaces, PCAPNG sections and
options, and (unless --header-only is set) full-scan packet counts, byte totals,
timestamps, duration, rates, strict timestamp ordering, declared FCS status, and
SHA-256 digests across one or more files.

Examples:
  packetcraftr files info capture.pcapng
  packetcraftr files info --header-only large.pcapng.zst
  packetcraftr files info --no-hash capture.pcap
  packetcraftr --output csv files info a.pcap b.pcapng c.pcapng.gz
  packetcraftr --output json files info - < capture.pcap";

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// One or more capture files to inspect; at most one may read stdin with -.
    #[arg(required = true, num_args = 1..)]
    pub(crate) paths: Vec<PathBuf>,
    /// Read only the container header and initial PCAPNG section and interface
    /// blocks, skipping packet scans and full-file SHA-256 hashing.
    #[arg(long)]
    pub(crate) header_only: bool,
    /// Skip SHA-256 digest computation during full scans.
    #[arg(long)]
    pub(crate) no_hash: bool,
    #[command(flatten)]
    pub(crate) limits: OfflineCaptureLimitsArgs,
}
