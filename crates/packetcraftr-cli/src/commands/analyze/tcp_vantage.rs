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
use crate::commands::{CommandExit, Spec};
use crate::errors::CliError;
use crate::output::contract::{Command, Format, PublishedType};
use crate::output::envelope::Published;
use crate::publication::emit_published;
use crate::terminal::emit_stdout_document;

pub(in crate::commands) mod output {
    use serde::Serialize;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct VariantRow {
        pub(crate) variant_index: usize,
        pub(crate) attempts_seen: usize,
        pub(crate) distinct_attempts: usize,
        pub(crate) option_digests: Vec<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct Report {
        pub(crate) frames_read: usize,
        pub(crate) syn_observations: usize,
        pub(crate) variants_seen: usize,
        pub(crate) variants: Vec<VariantRow>,
    }

    #[derive(Serialize)]
    pub(crate) struct VariantRecord<'a>(pub(crate) &'a VariantRow);

    impl crate::output::stream::StreamRecord for VariantRecord<'_> {
        fn event_name(&self) -> &'static str {
            "variant"
        }
    }
}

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

impl Spec for TcpVantage {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "tcpVantageSuccess",
            command: "tcp-vantage",
            rust_types: &["crate::commands::analyze::tcp_vantage::output::Report"],
            events: &[],
            example: "examples/documents/output-tcp-vantage-success.json",
        },
        PublishedType {
            definition: "tcpVantageStreamSuccess",
            command: "tcp-vantage",
            rust_types: &[
                "crate::commands::analyze::tcp_vantage::output::VariantRecord",
                "crate::commands::analyze::tcp_vantage::output::Report",
            ],
            events: &["complete", "variant"],
            example: "examples/documents/output-tcp-vantage-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        self.limits.resources(settings);
    }

    fn run(self, invocation: &crate::invocation::Invocation) -> Result<CommandExit, CliError> {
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
        let (frames, diagnostics) =
            super::frames::read_frames(invocation, &self.path, self.limits, None)?;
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
        let variants: Vec<output::VariantRow> = rows
            .into_iter()
            .map(|row| output::VariantRow {
                variant_index: row.variant_index,
                attempts_seen: row.attempts_seen,
                distinct_attempts: row.distinct_attempts,
                option_digests: row.option_digests,
            })
            .collect();
        let report = output::Report {
            frames_read: frame_count,
            syn_observations: observations.len(),
            variants_seen: variants.len(),
            variants,
        };
        match invocation.format {
            Format::Text => {
                let mut text = format!(
                    "frames_read={} syn_observations={} variants_seen={}\n",
                    report.frames_read, report.syn_observations, report.variants_seen,
                );
                for row in &report.variants {
                    text.push_str(&format!(
                        "variant={} attempts_seen={} distinct_attempts={} option_digests={}\n",
                        row.variant_index,
                        row.attempts_seen,
                        row.distinct_attempts,
                        row.option_digests.join(","),
                    ));
                }
                emit_stdout_document(invocation, &text)?;
                if !diagnostics.is_empty() {
                    crate::terminal::render_diagnostics_stderr(&diagnostics)?;
                }
            }
            Format::Json => {
                emit_published(
                    invocation,
                    Command::TcpVantage,
                    Published::new(report, diagnostics),
                )?;
            }
            Format::Ndjson => {
                for row in &report.variants {
                    invocation
                        .output
                        .emit_published(Published::new(output::VariantRecord(row), Vec::new()))?;
                }
                invocation
                    .output
                    .complete_published(Published::new(report, diagnostics))?;
            }
            other => other.unreachable(),
        }
        Ok(CommandExit::SUCCESS)
    }
}
