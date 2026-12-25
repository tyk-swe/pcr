// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use clap::Args;
use packetcraftr_core::analysis;
use packetcraftr_core::protocol::identity::EncapsulationIdentifier;

use crate::command_options::{DecodeArgs, OfflineLimitsArgs};
use crate::commands::offline_analysis::prepare;
use crate::commands::{CommandExit, Spec};
use crate::errors::CliError;
use crate::output::contract::{Command, Format, PublishedType};
use crate::output::envelope::Published;
use crate::publication::emit_published;
use crate::terminal::emit_stdout_document;

pub(crate) const AFTER_LONG_HELP: &str = r"Report first-hop identity conflicts observed in one capture: IPv4 addresses claimed by more than one ARP sender MAC, DHCPv4 Offer/ACK server identities, DHCPv6 Advertise/Reply server identities, and IPv6 Router Advertisement sources. Multiple legitimate servers or routers can exist, so counts are observations to reconcile with the authorized design, not proof that a server is rogue. No packets are sent and no names are resolved.

Example:
  packetcraftr analyze first-hop capture.pcapng";

#[derive(Debug, Args)]
pub(crate) struct FirstHop {
    /// Classic PCAP or PCAPNG input path; - reads redirected stdin.
    path: PathBuf,
    #[command(flatten)]
    decode: DecodeArgs,
    #[command(flatten)]
    limits: OfflineLimitsArgs,
}

pub(in crate::commands) mod output {
    use std::net::Ipv4Addr;

    use serde::Serialize;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct ArpConflict {
        pub(crate) address: Ipv4Addr,
        pub(crate) interface: Option<u32>,
        pub(crate) broadcast_domain: String,
        pub(crate) mac_addresses: Vec<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct Report {
        pub(crate) frames_read: u64,
        pub(crate) identities_truncated: bool,
        pub(crate) multiple_dhcp: bool,
        pub(crate) multiple_dhcpv6: bool,
        pub(crate) multiple_routers: bool,
        pub(crate) arp_conflicts: Vec<ArpConflict>,
        pub(crate) dhcp_servers: Vec<String>,
        pub(crate) dhcpv6_servers: Vec<String>,
        pub(crate) router_advertisers: Vec<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub(crate) enum ObservationRecord {
        ArpConflict {
            address: Ipv4Addr,
            interface: Option<u32>,
            broadcast_domain: String,
            mac_addresses: Vec<String>,
        },
        DhcpServer {
            server: String,
        },
        Dhcpv6Server {
            server: String,
        },
        RouterAdvertiser {
            router: String,
        },
    }

    impl crate::output::stream::StreamRecord for ObservationRecord {
        fn event_name(&self) -> &'static str {
            "observation"
        }
    }
}

fn broadcast_domain_text(domain: &[EncapsulationIdentifier]) -> String {
    if domain.is_empty() {
        return "-".to_owned();
    }
    domain
        .iter()
        .map(|tag| match tag {
            EncapsulationIdentifier::Vlan { vlan_id } => format!("vlan:{vlan_id}"),
            EncapsulationIdentifier::Vlan8021ad { vlan_id } => {
                format!("vlan8021ad:{vlan_id}")
            }
            _ => "other".to_owned(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

impl Spec for FirstHop {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "firstHopSuccess",
            command: "first-hop",
            rust_types: &["crate::commands::analyze::first_hop::output::Report"],
            events: &[],
            example: "examples/documents/output-first-hop-success.json",
        },
        PublishedType {
            definition: "firstHopStreamSuccess",
            command: "first-hop",
            rust_types: &[
                "crate::commands::analyze::first_hop::output::ObservationRecord",
                "crate::commands::analyze::first_hop::output::Report",
            ],
            events: &["complete", "observation"],
            example: "examples/documents/output-first-hop-complete.json",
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
        let prepared = prepare(self.limits, None, &self.decode)?;
        let mut reader = prepared.open(invocation, &self.path)?;
        let options = prepared.options(invocation);
        let report = analysis::first_hop::run(&mut reader, prepared.registry.clone(), &options)
            .map_err(CliError::classified)?;
        let payload = output::Report {
            frames_read: report.frames_read,
            identities_truncated: report.identities_truncated,
            multiple_dhcp: report.has_multiple_dhcp_servers(),
            multiple_dhcpv6: report.has_multiple_dhcpv6_servers(),
            multiple_routers: report.has_multiple_router_advertisers(),
            arp_conflicts: report
                .arp_conflicts
                .into_iter()
                .map(|conflict| output::ArpConflict {
                    address: conflict.address,
                    interface: conflict.interface,
                    broadcast_domain: broadcast_domain_text(&conflict.broadcast_domain),
                    mac_addresses: conflict
                        .mac_addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                })
                .collect(),
            dhcp_servers: report.dhcp_servers,
            dhcpv6_servers: report.dhcpv6_servers,
            router_advertisers: report.router_advertisers,
        };
        let truncation = reader.truncation_notice();
        match invocation.format {
            Format::Text => {
                let mut text = format!(
                    "frames_read={} identities_truncated={} arp_conflicts={} dhcp_servers={} dhcpv6_servers={} router_advertisers={} multiple_dhcp={} multiple_dhcpv6={} multiple_routers={}\n",
                    payload.frames_read,
                    payload.identities_truncated,
                    payload.arp_conflicts.len(),
                    payload.dhcp_servers.len(),
                    payload.dhcpv6_servers.len(),
                    payload.router_advertisers.len(),
                    payload.multiple_dhcp,
                    payload.multiple_dhcpv6,
                    payload.multiple_routers,
                );
                for conflict in &payload.arp_conflicts {
                    let interface = conflict
                        .interface
                        .map_or_else(|| "-".to_owned(), |interface| interface.to_string());
                    text.push_str(&format!(
                        "arp_conflict address={} interface={} broadcast_domain={} mac={}\n",
                        conflict.address,
                        interface,
                        conflict.broadcast_domain,
                        conflict.mac_addresses.join(",")
                    ));
                }
                for server in &payload.dhcp_servers {
                    text.push_str(&format!("dhcp_server {server}\n"));
                }
                for server in &payload.dhcpv6_servers {
                    text.push_str(&format!("dhcpv6_server {server}\n"));
                }
                for router in &payload.router_advertisers {
                    text.push_str(&format!("router_advertiser {router}\n"));
                }
                emit_stdout_document(invocation, &text)?;
                crate::input::emit_truncation_warning_stderr(truncation)?;
            }
            Format::Json => {
                emit_published(
                    invocation,
                    Command::FirstHop,
                    Published::new(payload, crate::input::truncation_diagnostics(truncation)),
                )?;
            }
            Format::Ndjson => {
                for conflict in &payload.arp_conflicts {
                    invocation.output.emit_published(Published::new(
                        output::ObservationRecord::ArpConflict {
                            address: conflict.address,
                            interface: conflict.interface,
                            broadcast_domain: conflict.broadcast_domain.clone(),
                            mac_addresses: conflict.mac_addresses.clone(),
                        },
                        Vec::new(),
                    ))?;
                }
                for server in &payload.dhcp_servers {
                    invocation.output.emit_published(Published::new(
                        output::ObservationRecord::DhcpServer {
                            server: server.clone(),
                        },
                        Vec::new(),
                    ))?;
                }
                for server in &payload.dhcpv6_servers {
                    invocation.output.emit_published(Published::new(
                        output::ObservationRecord::Dhcpv6Server {
                            server: server.clone(),
                        },
                        Vec::new(),
                    ))?;
                }
                for router in &payload.router_advertisers {
                    invocation.output.emit_published(Published::new(
                        output::ObservationRecord::RouterAdvertiser {
                            router: router.clone(),
                        },
                        Vec::new(),
                    ))?;
                }
                invocation.output.complete_published(Published::new(
                    payload,
                    crate::input::truncation_diagnostics(truncation),
                ))?;
            }
            other => other.unreachable(),
        }
        Ok(CommandExit::SUCCESS)
    }
}
