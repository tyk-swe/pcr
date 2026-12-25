// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use packetcraftr_core::analysis::StreamRef;

use crate::command_options::{
    ApplicationLimitsArgs, DecodeArgs, OfflineLimitsArgs, Selector, stream_selector,
};

pub(crate) const AFTER_LONG_HELP: &str = r"Offline DNS message and transaction inspection over UDP and reassembled TCP on
port 53 and each --dns-port. Pairs queries and responses by flow and DNS ID into
matched, unanswered, orphan, or duplicate transactions.

--filter runs per frame before TCP reassembly and combines with --stream as
logical AND while keeping stream indices capture-global. For TCP DNS, one-sided
filters such as `ip.src == 192.0.2.1` exclude return-direction segments before
reassembly; use bidirectional expressions such as `ip.addr == 192.0.2.1`.

Examples:
  packetcraftr analyze dns capture.pcapng
  packetcraftr analyze dns capture.pcapng --dns-port 5353 --stream udp:3
  packetcraftr analyze dns capture.pcapng --filter 'ip.addr == 192.0.2.1'
  packetcraftr --output ndjson analyze dns - < capture.pcapng";

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// PCAP/PCAPNG input; - reads redirected stdin. gzip and Zstd are detected.
    pub(crate) path: PathBuf,
    /// Keep only frames matching a display filter before TCP reassembly; for
    /// TCP DNS, use bidirectional expressions (such as `ip.addr == ...`) so
    /// both directions are retained. Stream indices stay capture-global.
    #[arg(long, value_name = "EXPR")]
    pub(crate) filter: Option<String>,
    /// Keep one whole conversation: tcp:INDEX or udp:INDEX.
    #[arg(long, value_name = "TRANSPORT:INDEX", value_parser = stream_selector)]
    pub(crate) stream: Option<Selector<StreamRef>>,
    /// Additional DNS service ports; repeat to add services. Port 53 is always analyzed.
    #[arg(long = "dns-port", value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    pub(crate) dns_ports: Vec<u16>,
    #[command(flatten)]
    pub(crate) application: ApplicationLimitsArgs,
    #[command(flatten)]
    pub(crate) decode: DecodeArgs,
    #[command(flatten)]
    pub(crate) limits: OfflineLimitsArgs,
}
