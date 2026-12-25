// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write as _;
use std::time::SystemTime;

use packetcraftr_netio::link::{Capability, Mode};
use serde::Serialize;

use crate::command_options::{InterfaceSelector, ScopeArgs};
use crate::commands::{CommandExit, Spec};
use crate::errors::CliError;
use crate::output::contract::{Command, Format, PublishedType};
use crate::output::envelope::Published;
use crate::publication::emit_published;
use crate::terminal::emit_stdout_document;

pub(crate) const AFTER_LONG_HELP: &str = r"Preflight is passive: it sends no packet, resolves no name, and opens no capture. It reports what this build and each selected interface can do, and it validates an engagement scope file when one is given. Operating system permission for raw sockets or capture is not probed, because probing it would need the very operation preflight exists to avoid, so permission is always reported as not probed.

Examples:
  packetcraftr network preflight
  packetcraftr network preflight --interface lo
  packetcraftr network preflight --scope-file scope.json";

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Only report the interface with this name or numeric index.
    #[arg(long, value_name = "NAME_OR_INDEX", value_parser = crate::command_options::interface_selector)]
    pub(crate) interface: Option<crate::command_options::Selector<InterfaceSelector>>,
    #[command(flatten)]
    pub(crate) scope: ScopeArgs,
}

pub(in crate::commands) mod output {
    use super::Serialize;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct BuildFeatures {
        pub(crate) route: bool,
        pub(crate) layer2: bool,
        pub(crate) layer3: bool,
        pub(crate) permission: &'static str,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct ScopeSummary {
        pub(crate) label: String,
        pub(crate) digest: String,
        pub(crate) allowed: usize,
        pub(crate) denied: usize,
        pub(crate) window: &'static str,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct InterfaceRow {
        pub(crate) name: String,
        pub(crate) index: u32,
        pub(crate) addresses: usize,
        pub(crate) layer2: &'static str,
        pub(crate) layer3: &'static str,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct Report {
        pub(crate) build: BuildFeatures,
        pub(crate) scope: Option<ScopeSummary>,
        pub(crate) interfaces: Vec<InterfaceRow>,
        pub(crate) interfaces_error: Option<String>,
    }
}

impl Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[PublishedType {
        definition: "preflightSuccess",
        command: "preflight",
        rust_types: &["crate::commands::network::preflight::output::Report"],
        events: &[],
        example: "examples/documents/output-preflight-success.json",
    }];

    fn run(self, invocation: &crate::invocation::Invocation) -> Result<CommandExit, CliError> {
        let selector = self
            .interface
            .as_ref()
            .map(crate::command_options::Selector::get)
            .transpose()?;
        let interfaces = crate::system::interfaces(invocation, selector.as_ref())
            .map(|found| {
                found
                    .into_iter()
                    .map(|info| Row {
                        name: info.id.name,
                        index: info.id.index,
                        capability: info.capability,
                        addresses: info.addresses.len(),
                    })
                    .collect::<Vec<_>>()
            })
            .map_err(|error| error.message);
        let scope = crate::system::load_scope(invocation, &self.scope)?.map(|scope| {
            let digest = scope.digest();
            ScopeLine {
                label: scope.label,
                digest,
                allowed: scope.allowed_destinations.len(),
                denied: scope.denied_destinations.len(),
                window: window_state(scope.window),
            }
        });
        let features = build_features();
        match invocation.format {
            Format::Text => {
                emit_stdout_document(invocation, &render(&interfaces, scope.as_ref(), features))?;
            }
            Format::Json => {
                let report = build_report(&interfaces, scope.as_ref(), features);
                emit_published(
                    invocation,
                    Command::Preflight,
                    Published::new(report, Vec::new()),
                )?;
            }
            other => other.unreachable(),
        }
        Ok(CommandExit::SUCCESS)
    }
}

fn build_report(
    interfaces: &Result<Vec<Row>, String>,
    scope: Option<&ScopeLine>,
    features: Features,
) -> output::Report {
    let (rows, interfaces_error) = match interfaces {
        Ok(rows) => (
            rows.iter()
                .map(|row| output::InterfaceRow {
                    name: row.name.clone(),
                    index: row.index,
                    addresses: row.addresses,
                    layer2: ready(features.layer2, row.capability.supports(Mode::Layer2)),
                    layer3: ready(features.layer3, row.capability.supports(Mode::Layer3)),
                })
                .collect(),
            None,
        ),
        Err(reason) => (Vec::new(), Some(reason.clone())),
    };
    output::Report {
        build: output::BuildFeatures {
            route: features.route,
            layer2: features.layer2,
            layer3: features.layer3,
            permission: "not_probed",
        },
        scope: scope.map(|scope| output::ScopeSummary {
            label: scope.label.clone(),
            digest: scope.digest.clone(),
            allowed: scope.allowed,
            denied: scope.denied,
            window: scope.window,
        }),
        interfaces: rows,
        interfaces_error,
    }
}

#[derive(Clone, Copy)]
struct Features {
    route: bool,
    layer2: bool,
    layer3: bool,
}

fn build_features() -> Features {
    use packetcraftr_netio::NativeCapability;
    Features {
        route: NativeCapability::Route.check().is_ok(),
        layer2: NativeCapability::Transmission(Mode::Layer2).check().is_ok(),
        layer3: NativeCapability::Transmission(Mode::Layer3).check().is_ok(),
    }
}

struct Row {
    name: String,
    index: u32,
    capability: Capability,
    addresses: usize,
}

struct ScopeLine {
    label: String,
    digest: String,
    allowed: usize,
    denied: usize,
    window: &'static str,
}

fn window_state(window: Option<packetcraftr::policy::Window>) -> &'static str {
    use packetcraftr_core::clock::{Clock, SystemClock};

    let Some(window) = window else {
        return "none";
    };
    let now = SystemClock
        .wall_now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    window.state_at(now).as_str()
}

fn ready(built: bool, supported: bool) -> &'static str {
    if built && supported {
        "ready"
    } else {
        "unavailable"
    }
}

fn render(
    interfaces: &Result<Vec<Row>, String>,
    scope: Option<&ScopeLine>,
    features: Features,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "build route={} layer2={} layer3={} permission=not_probed",
        features.route, features.layer2, features.layer3
    );
    match scope {
        Some(scope) => {
            let _ = writeln!(
                out,
                "scope label={} digest={} allowed={} denied={} window={}",
                scope.label, scope.digest, scope.allowed, scope.denied, scope.window
            );
        }
        None => out.push_str("scope none\n"),
    }
    match interfaces {
        Ok(rows) if rows.is_empty() => out.push_str("interfaces none\n"),
        Ok(rows) => {
            for row in rows {
                let _ = writeln!(
                    out,
                    "interface={} index={} addresses={} layer2={} layer3={}",
                    row.name,
                    row.index,
                    row.addresses,
                    ready(features.layer2, row.capability.supports(Mode::Layer2)),
                    ready(features.layer3, row.capability.supports(Mode::Layer3)),
                );
            }
        }
        Err(reason) => {
            let _ = writeln!(out, "interfaces unavailable reason={reason}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(capability: Capability) -> Row {
        Row {
            name: "lab0".to_owned(),
            index: 2,
            capability,
            addresses: 1,
        }
    }

    #[test]
    fn readiness_needs_both_the_build_and_the_interface() {
        let offline = Features {
            route: false,
            layer2: false,
            layer3: false,
        };
        let text = render(&Ok(vec![row(Capability::Layer2AndLayer3)]), None, offline);
        assert!(text.contains("layer2=unavailable"), "{text}");
        assert!(text.contains("layer3=unavailable"), "{text}");
        assert!(text.contains("permission=not_probed"), "{text}");
        assert!(text.contains("scope none"), "{text}");

        let full = Features {
            route: true,
            layer2: true,
            layer3: true,
        };
        let text = render(&Ok(vec![row(Capability::Layer3)]), None, full);
        assert!(text.contains("layer2=unavailable"), "{text}");
        assert!(text.contains("layer3=ready"), "{text}");
    }

    #[test]
    fn enumeration_failure_is_reported_not_hidden() {
        let text = render(
            &Err("backend unavailable".to_owned()),
            Some(&ScopeLine {
                label: "lab".to_owned(),
                digest: "abc".to_owned(),
                allowed: 1,
                denied: 2,
                window: "after",
            }),
            build_features(),
        );
        assert!(
            text.contains("interfaces unavailable reason=backend unavailable"),
            "{text}"
        );
        assert!(
            text.contains("scope label=lab digest=abc allowed=1 denied=2 window=after"),
            "{text}"
        );
    }

    #[test]
    fn window_state_distinguishes_absent_and_bounded_scopes() {
        assert_eq!(window_state(None), "none");
        let past = packetcraftr::policy::Window {
            not_before_unix_seconds: Some(10),
            not_after_unix_seconds: Some(20),
        };
        assert_eq!(past.state_at(9).as_str(), "before");
        assert_eq!(past.state_at(10).as_str(), "active");
        assert_eq!(past.state_at(20).as_str(), "after");
    }
}
