// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::{Path, PathBuf};

use clap::Args;
use packetcraftr_core::analysis::fidelity;
use packetcraftr_core::error::Kind;

use crate::command_options::OfflineCaptureLimitsArgs;
use crate::commands::{CommandExit, Spec};
use crate::errors::CliError;
use crate::output::contract::{Command, Format, PublishedType};
use crate::output::envelope::Published;
use crate::publication::emit_published;
use crate::terminal::emit_stdout_document;

pub(crate) const AFTER_LONG_HELP: &str = r"Measures how much of the operator capture a sensor capture can see. Frames pair first by exact bytes, then by strict prefix of at least 20 captured bytes so snap-length truncation is counted separately from loss without treating degenerate prefixes as visibility. Timestamp skew is reported only for paired frames and assumes the two capture clocks are comparable. This measures capture visibility, not forwarding or detection.

Example:
  packetcraftr analyze capture-fidelity operator.pcapng sensor.pcapng";

#[derive(Debug, Args)]
pub(crate) struct CaptureFidelity {
    /// Operator PCAP or PCAPNG capture; - reads redirected stdin.
    operator: PathBuf,
    /// Sensor PCAP or PCAPNG capture of the same traffic.
    sensor: PathBuf,
    #[command(flatten)]
    limits: OfflineCaptureLimitsArgs,
}

pub(in crate::commands) mod output {
    use serde::Serialize;

    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub(crate) struct Report {
        pub(crate) operator_frames: u64,
        pub(crate) sensor_frames: u64,
        pub(crate) exact_matches: u64,
        pub(crate) truncated_matches: u64,
        pub(crate) operator_only: u64,
        pub(crate) sensor_only: u64,
        pub(crate) visibility_percent: Option<f64>,
        pub(crate) link_type_mismatches: u64,
        pub(crate) max_abs_skew_ms: Option<u128>,
        pub(crate) median_abs_skew_ms: Option<u128>,
    }
}

impl Spec for CaptureFidelity {
    const PUBLISHED: &'static [PublishedType] = &[PublishedType {
        definition: "captureFidelitySuccess",
        command: "capture-fidelity",
        rust_types: &["crate::commands::analyze::capture_fidelity::output::Report"],
        events: &[],
        example: "examples/documents/output-capture-fidelity-success.json",
    }];
    const OFFLINE: bool = true;

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        self.limits.resources(settings);
    }

    fn run(self, invocation: &crate::invocation::Invocation) -> Result<CommandExit, CliError> {
        if self.operator == Path::new("-") && self.sensor == Path::new("-") {
            return Err(CliError::new(
                Kind::Usage,
                "operator and sensor captures cannot both read stdin",
            ));
        }
        let (operator, mut diagnostics) =
            super::frames::read_frames(invocation, &self.operator, self.limits, Some("operator"))?;
        let (sensor, sensor_diagnostics) =
            super::frames::read_frames(invocation, &self.sensor, self.limits, Some("sensor"))?;
        diagnostics.extend(sensor_diagnostics);
        let report = fidelity::compare(&operator, &sensor);
        match invocation.format {
            Format::Text => {
                let visibility = report
                    .visibility_percent()
                    .map_or_else(|| "-".to_owned(), |value| format!("{value:.1}"));
                let optional = |value: Option<u128>| {
                    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
                };
                emit_stdout_document(
                    invocation,
                    &format!(
                        "operator_frames={} sensor_frames={} exact_matches={} truncated_matches={} operator_only={} sensor_only={} visibility_percent={visibility} link_type_mismatches={} max_abs_skew_ms={} median_abs_skew_ms={}\n",
                        report.operator_frames,
                        report.sensor_frames,
                        report.exact_matches,
                        report.truncated_matches,
                        report.operator_only,
                        report.sensor_only,
                        report.link_type_mismatches,
                        optional(report.max_abs_skew_ms),
                        optional(report.median_abs_skew_ms),
                    ),
                )?;
                if !diagnostics.is_empty() {
                    crate::terminal::render_diagnostics_stderr(&diagnostics)?;
                }
            }
            Format::Json => {
                let payload = output::Report {
                    operator_frames: report.operator_frames,
                    sensor_frames: report.sensor_frames,
                    exact_matches: report.exact_matches,
                    truncated_matches: report.truncated_matches,
                    operator_only: report.operator_only,
                    sensor_only: report.sensor_only,
                    visibility_percent: report.visibility_percent(),
                    link_type_mismatches: report.link_type_mismatches,
                    max_abs_skew_ms: report.max_abs_skew_ms,
                    median_abs_skew_ms: report.median_abs_skew_ms,
                };
                emit_published(
                    invocation,
                    Command::CaptureFidelity,
                    Published::new(payload, diagnostics),
                )?;
            }
            other => other.unreachable(),
        }
        Ok(CommandExit::SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use super::output::Report;

    #[test]
    fn report_serializes_u128_skew_values_losslessly() {
        let wide_skew = u128::from(u64::MAX) + 1_000;
        let report = Report {
            operator_frames: 1,
            sensor_frames: 1,
            exact_matches: 1,
            truncated_matches: 0,
            operator_only: 0,
            sensor_only: 0,
            visibility_percent: Some(100.0),
            link_type_mismatches: 0,
            max_abs_skew_ms: Some(u128::MAX),
            median_abs_skew_ms: Some(wide_skew),
        };
        let encoded = serde_json::to_string(&report).expect("serialize wide skew report");
        assert!(encoded.contains(&format!("\"max_abs_skew_ms\":{}", u128::MAX)));
        assert!(encoded.contains(&format!("\"median_abs_skew_ms\":{wide_skew}")));
    }
}
