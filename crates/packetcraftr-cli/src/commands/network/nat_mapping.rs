// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use packetcraftr::differential as lib;

use super::differential::campaign;
use crate::commands::{CommandExit, Spec};
use crate::errors::CliError;
use crate::output::contract::{Command, Format, PublishedType};
use crate::output::envelope::Published;
use crate::publication::emit_published;
use crate::terminal::emit_stdout_document;

pub(crate) const AFTER_LONG_HELP: &str = r"Classify NAT source-tuple stability from a differential Responder reception log. Only records matching a planned campaign attempt Variant, sequence, and payload digest are classified. Repeated records for one attempt count once. Conflicting sources for the same attempt make the log invalid. With --expected-source, a single matching tuple is reported as preserved; otherwise stable, port-varying, and address-varying mappings are distinguished. This observes one responder destination only, so stability here does not prove endpoint-independent mapping to other destinations.

Example:
  packetcraftr network nat-mapping responder-log.jsonl --campaign campaign.json --expected-source 192.0.2.10:53210";

const MAX_RECORDS: usize = 10_000;

#[derive(Debug, Args)]
pub(crate) struct NatMapping {
    /// Differential Responder reception log in JSON lines.
    log: PathBuf,
    /// Differential campaign aggregate that planned the probes in the log.
    #[arg(long)]
    campaign: PathBuf,
    /// Intended source IP:PORT before any NAT rewrite.
    #[arg(long)]
    expected_source: Option<SocketAddr>,
}

pub(in crate::commands) mod output {
    use serde::Serialize;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct Report {
        pub(crate) records: usize,
        pub(crate) behavior: &'static str,
        pub(crate) sources: Vec<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct SourceRecord<'a> {
        pub(crate) source: &'a str,
    }

    impl crate::output::stream::StreamRecord for SourceRecord<'_> {
        fn event_name(&self) -> &'static str {
            "source"
        }
    }
}

impl Spec for NatMapping {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "natMappingSuccess",
            command: "nat-mapping",
            rust_types: &["crate::commands::network::nat_mapping::output::Report"],
            events: &[],
            example: "examples/documents/output-nat-mapping-success.json",
        },
        PublishedType {
            definition: "natMappingStreamSuccess",
            command: "nat-mapping",
            rust_types: &[
                "crate::commands::network::nat_mapping::output::SourceRecord",
                "crate::commands::network::nat_mapping::output::Report",
            ],
            events: &["complete", "source"],
            example: "examples/documents/output-nat-mapping-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn run(self, invocation: &crate::invocation::Invocation) -> Result<CommandExit, CliError> {
        let inputs = campaign::load(invocation, &self.campaign, &self.log, Some(MAX_RECORDS))?;
        let mapping = lib::nat_mapping(
            &inputs.receptions,
            &inputs.campaign.attempts,
            self.expected_source,
        )
        .map_err(CliError::classified)?;
        let report = output::Report {
            records: mapping.records,
            behavior: mapping.behavior.as_str(),
            sources: mapping.sources.iter().map(ToString::to_string).collect(),
        };
        match invocation.format {
            Format::Text => {
                let mut text = format!(
                    "records={} sources={} behavior={}\n",
                    report.records,
                    report.sources.len(),
                    report.behavior,
                );
                for source in &report.sources {
                    text.push_str(&format!("source {source}\n"));
                }
                emit_stdout_document(invocation, &text)?;
            }
            Format::Json => {
                emit_published(
                    invocation,
                    Command::NatMapping,
                    Published::new(report, Vec::new()),
                )?;
            }
            Format::Ndjson => {
                for source in &report.sources {
                    invocation.output.emit_published(Published::new(
                        output::SourceRecord { source },
                        Vec::new(),
                    ))?;
                }
                invocation
                    .output
                    .complete_published(Published::new(report, Vec::new()))?;
            }
            other => other.unreachable(),
        }
        Ok(CommandExit::SUCCESS)
    }
}
