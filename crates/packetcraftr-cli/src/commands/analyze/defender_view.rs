// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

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

pub(in crate::commands) mod output {
    use serde::Serialize;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct CodePointCount {
        pub(crate) code: String,
        pub(crate) count: u64,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub(crate) struct Report {
        pub(crate) frames_read: u64,
        pub(crate) frames_matched: u64,
        pub(crate) tcp_streams: u64,
        pub(crate) sessions: u64,
        pub(crate) with_client: u64,
        pub(crate) with_server: u64,
        pub(crate) with_sni: u64,
        pub(crate) without_sni: u64,
        pub(crate) outer_sni: u64,
        pub(crate) ech: u64,
        pub(crate) sni: Vec<String>,
        pub(crate) alpn: Vec<String>,
        pub(crate) ja3: Vec<String>,
        pub(crate) ja4: Vec<String>,
        pub(crate) ja3s: Vec<String>,
        pub(crate) selected_versions: Vec<CodePointCount>,
        pub(crate) cipher_suites: Vec<CodePointCount>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub(crate) enum IndicatorRecord {
        Sni { value: String },
        Alpn { value: String },
        Ja3 { value: String },
        Ja4 { value: String },
        Ja3s { value: String },
        SelectedVersion { code: String, count: u64 },
        CipherSuite { code: String, count: u64 },
    }

    impl crate::output::stream::StreamRecord for IndicatorRecord {
        fn event_name(&self) -> &'static str {
            "indicator"
        }
    }
}

pub(crate) const AFTER_LONG_HELP: &str = r"Show the TCP TLS detection surface available without key logs. Sessions are assembled exactly as analyze tls assembles them, then reduced to the metadata a defender can still use: SNI presence and Encrypted ClientHello outer-name status, offered and selected ALPN, versions, cipher suites, and JA3, JA3S and JA4 fingerprints. No key log is accepted, no application data is decrypted, and QUIC stays with analyze quic and analyze http3.

Example:
  packetcraftr analyze defender-view capture.pcapng";

#[derive(Debug, Args)]
pub(crate) struct DefenderView {
    /// Classic PCAP or PCAPNG input path; - reads redirected stdin.
    path: PathBuf,
    #[command(flatten)]
    decode: DecodeArgs,
    /// Maximum handshake bytes buffered across every tracked conversation.
    #[arg(long, default_value_t = analysis::tls::Limits::default().max_buffered_bytes)]
    max_tls_buffer_bytes: usize,
    /// Maximum TLS conversations tracked concurrently.
    #[arg(long, default_value_t = analysis::tls::Limits::default().max_sessions)]
    max_tls_sessions: usize,
    /// Maximum bytes retained for distinct TLS metadata, including per-value bookkeeping.
    #[arg(long, default_value_t = 1024 * 1024)]
    max_metadata_bytes: usize,
    #[command(flatten)]
    limits: OfflineLimitsArgs,
}

#[derive(Default)]
struct Aggregate {
    remaining: usize,
    sessions: u64,
    with_client: u64,
    with_server: u64,
    with_sni: u64,
    without_sni: u64,
    outer_sni: u64,
    ech: u64,
    ja3: BTreeSet<String>,
    ja4: BTreeSet<String>,
    ja3s: BTreeSet<String>,
    sni: BTreeSet<String>,
    alpn: BTreeSet<String>,
    selected_versions: BTreeMap<u16, u64>,
    cipher_suites: BTreeMap<u16, u64>,
}

fn charge(remaining: &mut usize, value_bytes: usize) -> Result<(), CliError> {
    *remaining = remaining
        .checked_sub(value_bytes.saturating_add(64))
        .ok_or_else(|| {
            CliError::new(
                Kind::Usage,
                "defender-view metadata exceeds --max-metadata-bytes",
            )
        })?;
    Ok(())
}

fn count(values: &mut BTreeMap<u16, u64>, key: u16, remaining: &mut usize) -> Result<(), CliError> {
    match values.entry(key) {
        std::collections::btree_map::Entry::Occupied(mut entry) => *entry.get_mut() += 1,
        std::collections::btree_map::Entry::Vacant(entry) => {
            charge(remaining, size_of::<(u16, u64)>())?;
            entry.insert(1);
        }
    }
    Ok(())
}

fn retain(
    values: &mut BTreeSet<String>,
    value: &str,
    remaining: &mut usize,
) -> Result<(), CliError> {
    if values.contains(value) {
        return Ok(());
    }
    charge(remaining, value.len())?;
    values.insert(value.to_owned());
    Ok(())
}

impl Aggregate {
    fn observe(&mut self, session: &analysis::tls::Session) -> Result<(), CliError> {
        self.sessions += 1;
        if let Some(client) = &session.client {
            self.with_client += 1;
            match &client.sni {
                Some(sni) => {
                    self.with_sni += 1;
                    retain(&mut self.sni, sni, &mut self.remaining)?;
                }
                None => self.without_sni += 1,
            }
            if client.sni_is_outer {
                self.outer_sni += 1;
            }
            if client.ech {
                self.ech += 1;
            }
            retain(&mut self.ja3, &client.ja3, &mut self.remaining)?;
            retain(&mut self.ja4, &client.ja4, &mut self.remaining)?;
            for alpn in &client.alpn {
                retain(&mut self.alpn, alpn, &mut self.remaining)?;
            }
        }
        if let Some(server) = &session.server {
            self.with_server += 1;
            retain(&mut self.ja3s, &server.ja3s, &mut self.remaining)?;
            count(
                &mut self.selected_versions,
                server.selected_version,
                &mut self.remaining,
            )?;
            count(
                &mut self.cipher_suites,
                server.cipher_suite,
                &mut self.remaining,
            )?;
            if let Some(alpn) = &server.alpn {
                retain(&mut self.alpn, alpn, &mut self.remaining)?;
            }
        }
        Ok(())
    }
}

impl Spec for DefenderView {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "defenderViewSuccess",
            command: "defender-view",
            rust_types: &["crate::commands::analyze::defender_view::output::Report"],
            events: &[],
            example: "examples/documents/output-defender-view-success.json",
        },
        PublishedType {
            definition: "defenderViewStreamSuccess",
            command: "defender-view",
            rust_types: &[
                "crate::commands::analyze::defender_view::output::IndicatorRecord",
                "crate::commands::analyze::defender_view::output::Report",
            ],
            events: &["complete", "indicator"],
            example: "examples/documents/output-defender-view-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn run_time(&self) -> Option<&dyn crate::command_options::Bounded> {
        Some(&self.limits)
    }

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(settings, self, [
            max_tls_buffer_bytes: Bytes @ ActiveState preset(4194304, 33554432),
            max_tls_sessions: Count @ ActiveState preset(128, 2048),
            max_metadata_bytes: Bytes @ ResultRetention,
        ]);
        self.limits.resources(
            settings,
            crate::command_options::AnalysisStages::with_tcp(true),
        );
    }

    fn run(self, invocation: &crate::invocation::Invocation) -> Result<CommandExit, CliError> {
        if self.max_tls_buffer_bytes < analysis::tls::MAX_DIRECTION_BUFFER {
            return Err(CliError::classified(analysis::Error::InvalidLimit {
                field: "--max-tls-buffer-bytes",
                value: u64::try_from(self.max_tls_buffer_bytes).unwrap_or(u64::MAX),
                reason: analysis::Constraint::AtLeastTlsDirectionBuffer,
            }));
        }
        let collector = analysis::tls::Collector::new(analysis::tls::Limits {
            max_sessions: self.max_tls_sessions,
            max_buffered_bytes: self.max_tls_buffer_bytes,
        })
        .map_err(CliError::classified)?;
        let prepared = prepare(self.limits, None, &self.decode)?;
        let session = prepared.session(invocation, collector, None);
        let mut reader = prepared.open(invocation, &self.path)?;
        let mut aggregate = Aggregate {
            remaining: self.max_metadata_bytes,
            ..Aggregate::default()
        };
        let outcome = session
            .run(
                &mut reader,
                crate::commands::offline_analysis::ip_event_sink(Format::Text, &invocation.output),
                |event| {
                    aggregate
                        .observe(&event.session)
                        .map_err(CliError::into_boundary_error)
                },
            )
            .map_err(CliError::classified)?;

        let truncation = reader.truncation_notice();
        match invocation.format {
            Format::Text => {
                let mut text = format!(
                    "frames_read={} frames_matched={} tcp_streams={} sessions={} with_client={} with_server={} with_sni={} without_sni={} outer_sni={} ech={} distinct_ja3={} distinct_ja4={} distinct_ja3s={} distinct_sni={} distinct_alpn={}\n",
                    outcome.run.frames_read,
                    outcome.run.frames_matched,
                    outcome.summary.tcp_streams,
                    aggregate.sessions,
                    aggregate.with_client,
                    aggregate.with_server,
                    aggregate.with_sni,
                    aggregate.without_sni,
                    aggregate.outer_sni,
                    aggregate.ech,
                    aggregate.ja3.len(),
                    aggregate.ja4.len(),
                    aggregate.ja3s.len(),
                    aggregate.sni.len(),
                    aggregate.alpn.len(),
                );
                for value in &aggregate.sni {
                    text.push_str(&format!("sni {}\n", crate::terminal::escaped(value)));
                }
                for value in &aggregate.alpn {
                    text.push_str(&format!("alpn {}\n", crate::terminal::escaped(value)));
                }
                for value in &aggregate.ja3 {
                    text.push_str(&format!("ja3 {}\n", crate::terminal::escaped(value)));
                }
                for value in &aggregate.ja4 {
                    text.push_str(&format!("ja4 {}\n", crate::terminal::escaped(value)));
                }
                for value in &aggregate.ja3s {
                    text.push_str(&format!("ja3s {}\n", crate::terminal::escaped(value)));
                }
                for (version, count) in &aggregate.selected_versions {
                    text.push_str(&format!("selected_version 0x{version:04x} count={count}\n"));
                }
                for (cipher, count) in &aggregate.cipher_suites {
                    text.push_str(&format!("cipher_suite 0x{cipher:04x} count={count}\n"));
                }
                emit_stdout_document(invocation, &text)?;
                crate::input::emit_truncation_warning_stderr(truncation)?;
            }
            Format::Json | Format::Ndjson => {
                let diagnostics = crate::input::truncation_diagnostics(truncation);
                let report = output::Report {
                    frames_read: outcome.run.frames_read,
                    frames_matched: outcome.run.frames_matched,
                    tcp_streams: outcome.summary.tcp_streams,
                    sessions: aggregate.sessions,
                    with_client: aggregate.with_client,
                    with_server: aggregate.with_server,
                    with_sni: aggregate.with_sni,
                    without_sni: aggregate.without_sni,
                    outer_sni: aggregate.outer_sni,
                    ech: aggregate.ech,
                    sni: aggregate.sni.into_iter().collect(),
                    alpn: aggregate.alpn.into_iter().collect(),
                    ja3: aggregate.ja3.into_iter().collect(),
                    ja4: aggregate.ja4.into_iter().collect(),
                    ja3s: aggregate.ja3s.into_iter().collect(),
                    selected_versions: aggregate
                        .selected_versions
                        .into_iter()
                        .map(|(version, count)| output::CodePointCount {
                            code: format!("0x{version:04x}"),
                            count,
                        })
                        .collect(),
                    cipher_suites: aggregate
                        .cipher_suites
                        .into_iter()
                        .map(|(cipher, count)| output::CodePointCount {
                            code: format!("0x{cipher:04x}"),
                            count,
                        })
                        .collect(),
                };
                if invocation.format == Format::Json {
                    emit_published(
                        invocation,
                        Command::DefenderView,
                        Published::new(report, diagnostics),
                    )?;
                } else {
                    for value in &report.sni {
                        invocation.output.emit_published(Published::new(
                            output::IndicatorRecord::Sni {
                                value: value.clone(),
                            },
                            Vec::new(),
                        ))?;
                    }
                    for value in &report.alpn {
                        invocation.output.emit_published(Published::new(
                            output::IndicatorRecord::Alpn {
                                value: value.clone(),
                            },
                            Vec::new(),
                        ))?;
                    }
                    for value in &report.ja3 {
                        invocation.output.emit_published(Published::new(
                            output::IndicatorRecord::Ja3 {
                                value: value.clone(),
                            },
                            Vec::new(),
                        ))?;
                    }
                    for value in &report.ja4 {
                        invocation.output.emit_published(Published::new(
                            output::IndicatorRecord::Ja4 {
                                value: value.clone(),
                            },
                            Vec::new(),
                        ))?;
                    }
                    for value in &report.ja3s {
                        invocation.output.emit_published(Published::new(
                            output::IndicatorRecord::Ja3s {
                                value: value.clone(),
                            },
                            Vec::new(),
                        ))?;
                    }
                    for entry in &report.selected_versions {
                        invocation.output.emit_published(Published::new(
                            output::IndicatorRecord::SelectedVersion {
                                code: entry.code.clone(),
                                count: entry.count,
                            },
                            Vec::new(),
                        ))?;
                    }
                    for entry in &report.cipher_suites {
                        invocation.output.emit_published(Published::new(
                            output::IndicatorRecord::CipherSuite {
                                code: entry.code.clone(),
                                count: entry.count,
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
