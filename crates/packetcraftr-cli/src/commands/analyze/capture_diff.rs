// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::{Path, PathBuf};

use clap::Args;
use packetcraftr_core::analysis;
use packetcraftr_core::error::Kind;

use crate::command_options::{DecodeArgs, OfflineLimitsArgs};
use crate::commands::offline_analysis::prepare;
use crate::commands::{CommandExit, Spec};
use crate::errors::CliError;
use crate::output::contract::{Command, Format, PublishedType};
use crate::output::envelope::Published;
use crate::publication::emit_published;
use crate::terminal::emit_stdout_document;

pub(crate) const AFTER_LONG_HELP: &str = r"Compare passive inventories from a baseline capture and a later capture. Hosts, observed transport ports, protocols, and ARP-established MAC addresses are compared by identity. New in this output means observed in the later capture and not observed in the baseline. It does not prove the host or service first existed then. No packets are sent and no names are resolved.

Example:
  packetcraftr analyze capture-diff baseline.pcapng current.pcapng";

#[derive(Debug, Args)]
pub(crate) struct CaptureDiff {
    /// Baseline PCAP or PCAPNG capture.
    before: PathBuf,
    /// Later PCAP or PCAPNG capture.
    after: PathBuf,
    #[command(flatten)]
    decode: DecodeArgs,
    #[command(flatten)]
    limits: OfflineLimitsArgs,
}

pub(in crate::commands) mod output {
    use std::net::IpAddr;

    use serde::Serialize;

    use crate::commands::offline_analysis::output::StreamTransport as Transport;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct HostPort {
        pub(crate) address: IpAddr,
        pub(crate) transport: Transport,
        pub(crate) port: u16,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct MacChange {
        pub(crate) address: IpAddr,
        pub(crate) before: Vec<String>,
        pub(crate) after: Vec<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct Report {
        pub(crate) before_frames: u64,
        pub(crate) after_frames: u64,
        pub(crate) new_hosts: Vec<IpAddr>,
        pub(crate) gone_hosts: Vec<IpAddr>,
        pub(crate) new_ports: Vec<HostPort>,
        pub(crate) gone_ports: Vec<HostPort>,
        pub(crate) new_protocols: Vec<String>,
        pub(crate) gone_protocols: Vec<String>,
        pub(crate) mac_changes: Vec<MacChange>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub(crate) enum ChangeRecord {
        NewHost {
            address: IpAddr,
        },
        GoneHost {
            address: IpAddr,
        },
        NewPort {
            address: IpAddr,
            transport: Transport,
            port: u16,
        },
        GonePort {
            address: IpAddr,
            transport: Transport,
            port: u16,
        },
        NewProtocol {
            protocol: String,
        },
        GoneProtocol {
            protocol: String,
        },
        MacChange {
            address: IpAddr,
            before: Vec<String>,
            after: Vec<String>,
        },
    }

    impl crate::output::stream::StreamRecord for ChangeRecord {
        fn event_name(&self) -> &'static str {
            "change"
        }
    }
}

impl Spec for CaptureDiff {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "captureDiffSuccess",
            command: "capture-diff",
            rust_types: &["crate::commands::analyze::capture_diff::output::Report"],
            events: &[],
            example: "examples/documents/output-capture-diff-success.json",
        },
        PublishedType {
            definition: "captureDiffStreamSuccess",
            command: "capture-diff",
            rust_types: &[
                "crate::commands::analyze::capture_diff::output::ChangeRecord",
                "crate::commands::analyze::capture_diff::output::Report",
            ],
            events: &["change", "complete"],
            example: "examples/documents/output-capture-diff-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn run_time(&self) -> Option<&dyn crate::command_options::Bounded> {
        Some(&self.limits)
    }

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        self.limits.resources(
            settings,
            crate::command_options::AnalysisStages::with_tcp(false),
        );
    }

    fn run(self, invocation: &crate::invocation::Invocation) -> Result<CommandExit, CliError> {
        if self.before == Path::new("-") && self.after == Path::new("-") {
            return Err(CliError::new(
                Kind::Usage,
                "baseline and later captures cannot both read stdin",
            ));
        }
        let prepared = prepare(self.limits, None, &self.decode)?;
        let inventory = |label: &str,
                         path: &Path|
         -> Result<
            (
                analysis::inventory::Report,
                Option<packetcraftr_core::diagnostic::Diagnostic>,
            ),
            CliError,
        > {
            let mut reader = prepared.open(invocation, path)?;
            let options = prepared.options(invocation);
            let report = analysis::inventory::run(&mut reader, prepared.registry.clone(), &options)
                .map_err(CliError::classified)?;
            let diagnostic = reader
                .truncation_notice()
                .map(|notice| crate::input::labeled_truncation_diagnostic(label, notice));
            Ok((report, diagnostic))
        };
        let (before, before_truncation) = inventory("before", &self.before)?;
        let (after, after_truncation) = inventory("after", &self.after)?;
        let diagnostics: Vec<_> = before_truncation
            .into_iter()
            .chain(after_truncation)
            .collect();
        let diff = analysis::inventory::diff(&before, &after);
        match invocation.format {
            Format::Text => {
                let mut text = format!(
                    "before_frames={} after_frames={} new_hosts={} gone_hosts={} new_ports={} gone_ports={} new_protocols={} gone_protocols={} mac_changes={}\n",
                    before.frames_read,
                    after.frames_read,
                    diff.new_hosts.len(),
                    diff.gone_hosts.len(),
                    diff.new_ports.len(),
                    diff.gone_ports.len(),
                    diff.new_protocols.len(),
                    diff.gone_protocols.len(),
                    diff.mac_changes.len(),
                );
                for host in &diff.new_hosts {
                    text.push_str(&format!("new_host {host}\n"));
                }
                for host in &diff.gone_hosts {
                    text.push_str(&format!("gone_host {host}\n"));
                }
                for port in &diff.new_ports {
                    text.push_str(&format!(
                        "new_port {} {:?}/{}\n",
                        port.address, port.observed_port.transport, port.observed_port.port
                    ));
                }
                for port in &diff.gone_ports {
                    text.push_str(&format!(
                        "gone_port {} {:?}/{}\n",
                        port.address, port.observed_port.transport, port.observed_port.port
                    ));
                }
                for protocol in &diff.new_protocols {
                    text.push_str(&format!("new_protocol {protocol}\n"));
                }
                for protocol in &diff.gone_protocols {
                    text.push_str(&format!("gone_protocol {protocol}\n"));
                }
                for change in &diff.mac_changes {
                    let render = |macs: &[packetcraftr_core::packet::MacAddress]| {
                        if macs.is_empty() {
                            "-".to_owned()
                        } else {
                            macs.iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        }
                    };
                    text.push_str(&format!(
                        "mac_change {} before={} after={}\n",
                        change.address,
                        render(&change.before),
                        render(&change.after),
                    ));
                }
                emit_stdout_document(invocation, &text)?;
                if !diagnostics.is_empty() {
                    crate::terminal::render_diagnostics_stderr(&diagnostics)?;
                }
            }
            Format::Json | Format::Ndjson => {
                let report = output::Report {
                    before_frames: before.frames_read,
                    after_frames: after.frames_read,
                    new_hosts: diff.new_hosts,
                    gone_hosts: diff.gone_hosts,
                    new_ports: diff
                        .new_ports
                        .into_iter()
                        .map(|port| output::HostPort {
                            address: port.address,
                            transport: port.observed_port.transport.into(),
                            port: port.observed_port.port,
                        })
                        .collect(),
                    gone_ports: diff
                        .gone_ports
                        .into_iter()
                        .map(|port| output::HostPort {
                            address: port.address,
                            transport: port.observed_port.transport.into(),
                            port: port.observed_port.port,
                        })
                        .collect(),
                    new_protocols: diff.new_protocols,
                    gone_protocols: diff.gone_protocols,
                    mac_changes: diff
                        .mac_changes
                        .into_iter()
                        .map(|change| output::MacChange {
                            address: change.address,
                            before: change.before.iter().map(ToString::to_string).collect(),
                            after: change.after.iter().map(ToString::to_string).collect(),
                        })
                        .collect(),
                };
                if invocation.format == Format::Json {
                    emit_published(
                        invocation,
                        Command::CaptureDiff,
                        Published::new(report, diagnostics),
                    )?;
                } else {
                    for &address in &report.new_hosts {
                        invocation.output.emit_published(Published::new(
                            output::ChangeRecord::NewHost { address },
                            Vec::new(),
                        ))?;
                    }
                    for &address in &report.gone_hosts {
                        invocation.output.emit_published(Published::new(
                            output::ChangeRecord::GoneHost { address },
                            Vec::new(),
                        ))?;
                    }
                    for port in &report.new_ports {
                        invocation.output.emit_published(Published::new(
                            output::ChangeRecord::NewPort {
                                address: port.address,
                                transport: port.transport,
                                port: port.port,
                            },
                            Vec::new(),
                        ))?;
                    }
                    for port in &report.gone_ports {
                        invocation.output.emit_published(Published::new(
                            output::ChangeRecord::GonePort {
                                address: port.address,
                                transport: port.transport,
                                port: port.port,
                            },
                            Vec::new(),
                        ))?;
                    }
                    for protocol in &report.new_protocols {
                        invocation.output.emit_published(Published::new(
                            output::ChangeRecord::NewProtocol {
                                protocol: protocol.clone(),
                            },
                            Vec::new(),
                        ))?;
                    }
                    for protocol in &report.gone_protocols {
                        invocation.output.emit_published(Published::new(
                            output::ChangeRecord::GoneProtocol {
                                protocol: protocol.clone(),
                            },
                            Vec::new(),
                        ))?;
                    }
                    for change in &report.mac_changes {
                        invocation.output.emit_published(Published::new(
                            output::ChangeRecord::MacChange {
                                address: change.address,
                                before: change.before.clone(),
                                after: change.after.clone(),
                            },
                            Vec::new(),
                        ))?;
                    }
                    invocation
                        .output
                        .complete_published(Published::new(report, diagnostics))?;
                }
            }
            other => other.unreachable(),
        }
        Ok(CommandExit::SUCCESS)
    }
}
