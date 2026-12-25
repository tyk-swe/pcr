// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use clap::ValueEnum;

use crate::command_options::{DecodeArgs, OfflineLimitsArgs};

pub(crate) const AFTER_LONG_HELP: &str = r"Offline conversation payload extraction using capture-global `tcp:INDEX` or
`udp:INDEX` numbering (first sender is `client`). Raw output requires a single
direction. `--write DIR` atomically stages `TRANSPORT-INDEX-client.bin` and
`TRANSPORT-INDEX-server.bin` in an existing directory without overwriting files.
If a later file cannot be published, earlier files are retained and named in
the error.

--filter runs per frame before TCP reassembly and combines with --stream as
logical AND while keeping stream indices capture-global. One-sided filters
such as `ip.src == 192.0.2.1` exclude return-direction TCP segments before
reassembly; use bidirectional expressions such as `ip.addr == 192.0.2.1`.

Examples:
  packetcraftr analyze follow capture.pcapng --stream tcp:0
  packetcraftr analyze follow capture.pcapng --stream tcp:0 --filter 'ip.addr == 192.0.2.1'
  packetcraftr analyze follow capture.pcapng --stream tcp:0 --direction client --output raw > client.bin
  mkdir -p ./directions && packetcraftr analyze follow capture.pcapng --stream tcp:0 --write ./directions
  packetcraftr --output json analyze follow capture.pcapng --stream udp:2
  packetcraftr --output ndjson analyze follow capture.pcapng --stream tcp:7";

/// How a followed conversation's chunks are narrowed by sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Direction {
    /// Both directions, interleaved in delivery order.
    Both,
    /// Only bytes the client — the conversation's first captured sender — sent.
    Client,
    /// Only bytes the server sent.
    Server,
}

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Classic PCAP or PCAPNG input path; - reads redirected stdin.
    pub(crate) path: PathBuf,
    /// Keep only frames matching a display filter before TCP reassembly; use
    /// bidirectional expressions (such as `ip.addr == ...`) so both TCP
    /// directions are retained. Combines with --stream as logical AND while
    /// keeping stream indices capture-global.
    #[arg(long, value_name = "EXPR")]
    pub(crate) filter: Option<String>,
    /// Conversation to follow, as `tcp:INDEX` or `udp:INDEX`, using the
    /// same indices stats reports and stream filters match.
    #[arg(long, value_name = "TRANSPORT:INDEX", value_parser = crate::command_options::stream_selector)]
    pub(crate) stream: crate::command_options::Selector<packetcraftr_core::analysis::StreamRef>,
    /// Which sender's bytes to emit.
    #[arg(long, value_enum, default_value_t = Direction::Both)]
    pub(crate) direction: Direction,
    /// Save each selected direction's payload into an existing writable DIR as
    /// `TRANSPORT-INDEX-client.bin` and `TRANSPORT-INDEX-server.bin`, staged
    /// and published atomically without overwriting existing files. If a later
    /// file cannot be published, earlier files are retained and named in the
    /// error. An empty direction produces an empty file.
    #[arg(long, value_name = "DIR")]
    pub(crate) write: Option<PathBuf>,
    /// Total payload bytes allowed across all direction files `--write` saves.
    #[arg(long, default_value_t = 64*1024*1024)]
    pub(crate) max_application_output_bytes: usize,
    /// NSS TLS key log for decrypting TLS 1.2/1.3 TCP streams.
    #[arg(long, value_name = "PATH")]
    pub(crate) keylog: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) limits: OfflineLimitsArgs,
    #[command(flatten)]
    pub(crate) decode: DecodeArgs,
}
