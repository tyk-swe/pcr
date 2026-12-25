// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use clap::Args;
use packetcraftr::differential::tcp_vantage;
use packetcraftr_core::decode::{Dissector, Options as DecodeOptions};
use packetcraftr_core::error::Kind;
use packetcraftr_core::protocol::identity;
use sha2::{Digest, Sha256};

use crate::command_options::OfflineCaptureLimitsArgs;
use crate::commands::{CommandExit, Generate};
use crate::errors::CliError;
use crate::output::contract::Format;
use crate::terminal::emit_stdout_document;

pub(crate) const AFTER_LONG_HELP: &str = r"Classify recorded TCP SYN segments by their source and destination, sequence range, and TCP option bytes. Attempt sequences use base + variant * 4096 + attempt. The output counts distinct attempts and lists the SHA-256 digests of the option bytes seen for each variant.

Example:
  packetcraftr analyze tcp-vantage responder.pcapng --base-sequence 100000 --source 192.0.2.10:40000 --endpoint 198.51.100.20:443 --variants 4 --repeats 3";

#[derive(Debug, Args)]
pub(crate) struct TcpVantage {
    /// Responder-side PCAP or PCAPNG capture; - reads redirected stdin.
    path: PathBuf,
    /// Sequence number of variant 0 attempt 0.
    #[arg(long)]
    base_sequence: u32,
    /// Planned source IP:PORT for every counted SYN.
    #[arg(long)]
    source: std::net::SocketAddr,
    /// Planned destination IP:PORT for every counted SYN.
    #[arg(long)]
    endpoint: std::net::SocketAddr,
    /// Number of variants in the plan (1..=1048576).
    #[arg(long)]
    variants: usize,
    /// Attempts per variant in the plan (1..=4096).
    #[arg(long)]
    repeats: u32,
    #[command(flatten)]
    limits: OfflineCaptureLimitsArgs,
}

impl Generate for TcpVantage {
    fn generate(
        self,
        invocation: &crate::invocation::Invocation,
        _: fn() -> clap::Command,
    ) -> Result<CommandExit, CliError> {
        let format = invocation.format;
        if format != Format::Text {
            return Err(CliError::new(
                Kind::Usage,
                format!("tcp-vantage prints text only, not --output {format}"),
            ));
        }
        if !(1..=tcp_vantage::MAX_VARIANTS).contains(&self.variants)
            || !(1..=tcp_vantage::ATTEMPTS_PER_VARIANT).contains(&self.repeats)
        {
            return Err(CliError::new(
                Kind::Usage,
                format!(
                    "--variants must be within 1..={} and --repeats must be within 1..={}",
                    tcp_vantage::MAX_VARIANTS,
                    tcp_vantage::ATTEMPTS_PER_VARIANT,
                ),
            ));
        }
        let frames = super::frames::read_frames(invocation, &self.path, self.limits, None)?;
        let dissector = Dissector::new(packetcraftr_core::protocol::builtin::registry());
        let mut observations = Vec::new();
        let frame_count = frames.len();
        for frame in frames {
            let Ok(decoded) = dissector.decode(frame, DecodeOptions::default()) else {
                continue;
            };
            let Some((index, tcp)) = decoded
                .packet
                .iter()
                .enumerate()
                .find_map(|(index, layer)| identity::tcp_header(layer).map(|tcp| (index, tcp)))
            else {
                continue;
            };
            if tcp.flags & 0x012 != 0x002 || tcp.flags & 0x004 != 0 {
                continue;
            }
            let endpoints = decoded
                .packet
                .iter()
                .take(index)
                .rev()
                .find_map(identity::network_endpoints);
            if endpoints != Some((self.source.ip(), self.endpoint.ip()))
                || tcp.source_port != self.source.port()
                || tcp.destination_port != self.endpoint.port()
            {
                continue;
            }
            let (variant_index, attempt_seq) =
                tcp_vantage::decode_sequence(self.base_sequence, tcp.sequence);
            if variant_index >= self.variants || attempt_seq >= self.repeats {
                continue;
            }
            let Some(options) = decoded.layout.layer(index).and_then(|layout| {
                layout
                    .fields
                    .iter()
                    .find(|field| field.name(layout.schema) == Some("options"))
                    .and_then(|field| {
                        decoded
                            .frame
                            .bytes()
                            .get(field.range.start..field.range.end)
                    })
            }) else {
                continue;
            };
            observations.push(tcp_vantage::Observation {
                variant_index,
                attempt_seq,
                options_sha256: packetcraftr_core::field::hex::compact_hex(&Sha256::digest(
                    options,
                )),
            });
        }
        let rows = tcp_vantage::classify(&observations);
        let mut text = format!(
            "frames_read={} syn_observations={} variants_seen={}\n",
            frame_count,
            observations.len(),
            rows.len(),
        );
        for row in &rows {
            text.push_str(&format!(
                "variant={} attempts_seen={} distinct_attempts={} option_digests={}\n",
                row.variant_index,
                row.attempts_seen,
                row.distinct_attempts,
                row.option_digests.join(","),
            ));
        }
        emit_stdout_document(invocation, &text)?;
        Ok(CommandExit::SUCCESS)
    }
}
