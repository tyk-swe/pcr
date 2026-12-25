// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use packetcraftr_core::analysis::StreamRef;

use crate::command_options::{
    ApplicationLimitsArgs, DecodeArgs, OfflineLimitsArgs, Selector, stream_selector,
};

pub(crate) const AFTER_LONG_HELP: &str = r"Offline HTTP/1 inspection over reassembled TCP streams on ports 80, 8080, and
each --http-port. Bodies are counted against --max-http-body-bytes and discarded
unless --export-objects DIR is given.

--filter runs per frame before TCP reassembly and combines with --stream as
logical AND while keeping stream indices capture-global. One-sided filters
such as `ip.src == 192.0.2.1` exclude return-direction TCP segments before
reassembly; use bidirectional expressions such as `ip.addr == 192.0.2.1`.

Examples:
  packetcraftr analyze http capture.pcapng
  packetcraftr analyze http capture.pcapng --http-port 8000 --stream tcp:2
  packetcraftr analyze http capture.pcapng --export-objects ./out
  packetcraftr analyze http capture.pcapng --filter 'ip.addr == 192.0.2.1'
  packetcraftr --output json analyze http capture.pcapng";

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// PCAP/PCAPNG input; - reads redirected stdin. gzip and Zstd are detected.
    pub(crate) path: PathBuf,
    /// Keep only frames matching a display filter before TCP reassembly; use
    /// bidirectional expressions (such as `ip.addr == ...`) so both TCP
    /// directions are retained. Stream indices stay capture-global.
    #[arg(long, value_name = "EXPR")]
    pub(crate) filter: Option<String>,
    /// Select a whole TCP conversation, using tcp:INDEX.
    #[arg(long, value_name = "TRANSPORT:INDEX", value_parser = stream_selector)]
    pub(crate) stream: Option<Selector<StreamRef>>,
    /// Additional cleartext HTTP/1 ports; repeat to add services. Ports 80 and
    /// 8080 are always inspected.
    #[arg(long = "http-port", value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    pub(crate) http_ports: Vec<u16>,
    /// Export decoded HTTP/1 request and response bodies and http-objects.json
    /// into an existing writable directory without overwriting existing files.
    #[arg(long, value_name = "DIR")]
    pub(crate) export_objects: Option<PathBuf>,
    /// Maximum counted entity bytes in one message. Bodies are discarded unless
    /// --export-objects is set.
    #[arg(long, default_value_t = 16 * 1024 * 1024, value_parser = clap::value_parser!(u64).range(1..=256 * 1024 * 1024))]
    pub(crate) max_http_body_bytes: u64,
    /// NSS TLS key log for decrypting HTTPS (TLS 1.2/1.3) TCP streams.
    #[arg(long, value_name = "PATH")]
    pub(crate) keylog: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) application: ApplicationLimitsArgs,
    #[command(flatten)]
    pub(crate) decode: DecodeArgs,
    #[command(flatten)]
    pub(crate) limits: OfflineLimitsArgs,
}
