// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use packetcraftr::differential as lib;
use packetcraftr_core::error::Kind;

use super::differential::campaign;
use crate::commands::{CommandExit, Generate};
use crate::errors::CliError;
use crate::output::contract::Format;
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

impl Generate for NatMapping {
    fn generate(
        self,
        invocation: &crate::invocation::Invocation,
        _: fn() -> clap::Command,
    ) -> Result<CommandExit, CliError> {
        let format = invocation.format;
        if format != Format::Text {
            return Err(CliError::new(
                Kind::Usage,
                format!("nat-mapping prints text only, not --output {format}"),
            ));
        }
        let inputs = campaign::load(invocation, &self.campaign, &self.log, Some(MAX_RECORDS))?;
        let mapping = lib::nat_mapping(
            &inputs.receptions,
            &inputs.campaign.attempts,
            self.expected_source,
        )
        .map_err(CliError::classified)?;
        let mut text = format!(
            "records={} sources={} behavior={}\n",
            mapping.records,
            mapping.sources.len(),
            mapping.behavior.as_str(),
        );
        for source in &mapping.sources {
            text.push_str(&format!("source {source}\n"));
        }
        emit_stdout_document(invocation, &text)?;
        Ok(CommandExit::SUCCESS)
    }
}
