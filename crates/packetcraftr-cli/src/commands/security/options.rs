// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::{command_options::OutputBytes, errors::CliError, resources::Settings};
use clap::{Args, ValueEnum};
use packetcraftr_core::security::{self, Severity};

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(s: SeverityArg) -> Self {
        match s {
            SeverityArg::Info => Self::Info,
            SeverityArg::Low => Self::Low,
            SeverityArg::Medium => Self::Medium,
            SeverityArg::High => Self::High,
            SeverityArg::Critical => Self::Critical,
        }
    }
}
#[derive(Clone, Copy, Debug, Args)]
pub(in crate::commands) struct Bounds {
    /// Maximum retained security findings.
    #[arg(long, default_value_t = security::Limits::default().max_findings)]
    pub(super) max_findings: usize,
    /// Maximum distinct security groups or compared endpoints.
    #[arg(long, default_value_t = security::Limits::default().max_groups)]
    pub(super) max_groups: usize,
    /// Maximum retained analysis observations.
    #[arg(long, default_value_t = security::Limits::default().max_observations)]
    pub(super) max_observations: usize,
    /// Maximum serialized result bytes, in every output format.
    #[arg(long, default_value_t = DEFAULT_MAX_RESULT_BYTES)]
    pub(in crate::commands) max_result_bytes: usize,
    /// Exit 1 when a finding meets or exceeds this severity.
    #[arg(long, value_enum)]
    pub(super) fail_on: Option<SeverityArg>,
    /// Exit 1 after publishing when report or finding evidence is incomplete.
    #[arg(long)]
    pub(super) fail_incomplete: bool,
}
fn incomplete(report: &security::Report) -> bool {
    !report.completeness.complete || report.findings.iter().any(|finding| !finding.complete)
}

pub(in crate::commands) const DEFAULT_MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;

impl Bounds {
    pub(in crate::commands) fn has_failure_gates(&self) -> bool {
        self.fail_on.is_some() || self.fail_incomplete
    }

    pub(in crate::commands) fn fails(&self, report: &security::Report) -> bool {
        report.meets(self.fail_on.map(Into::into)) || (self.fail_incomplete && incomplete(report))
    }

    pub(in crate::commands) fn fails_diff(
        &self,
        before: &security::Report,
        after: &security::Report,
    ) -> bool {
        after.meets(self.fail_on.map(Into::into))
            || (self.fail_incomplete && (incomplete(before) || incomplete(after)))
    }

    pub(in crate::commands) fn core(self) -> Result<security::Limits, CliError> {
        let limits = security::Limits {
            max_findings: self.max_findings,
            max_groups: self.max_groups,
            max_observations: self.max_observations,
        };
        limits.validate().map_err(CliError::classified)?;
        OutputBytes::new(self.max_result_bytes, "max-result-bytes")?;
        Ok(limits)
    }
    pub(in crate::commands) fn resources(&self, settings: &mut Settings<'_>) {
        crate::resources::declare!(settings, self, [
            max_findings: Count @ ResultRetention preset(256, 4096),
            max_groups: Count @ ActiveState preset(256, 4096),
            max_observations: Count @ ActiveState preset(10000, 100000),
            max_result_bytes: Bytes @ ResultRetention preset(2097152, 16777216),
        ]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestArgs {
        #[command(flatten)]
        bounds: Bounds,
    }

    #[test]
    fn output_limits_preserve_bounds_and_precedence() {
        let defaults = TestArgs::parse_from(["security"]).bounds;
        for (value, valid) in [
            (0, false),
            (1, true),
            (OutputBytes::MAX, true),
            (OutputBytes::MAX + 1, false),
        ] {
            let result = Bounds {
                max_result_bytes: value,
                ..defaults
            }
            .core();
            if valid {
                assert!(result.is_ok());
            } else {
                let error = result.unwrap_err();
                assert_eq!(
                    error.classification.kind,
                    packetcraftr_core::error::Kind::Usage
                );
                assert_eq!(
                    error.message,
                    format!("max-result-bytes must be in 1..={}", OutputBytes::MAX)
                );
            }
        }
        let core_error = Bounds {
            max_findings: 0,
            ..defaults
        }
        .core()
        .unwrap_err();
        let both_invalid = Bounds {
            max_findings: 0,
            max_result_bytes: 0,
            ..defaults
        }
        .core()
        .unwrap_err();
        assert_eq!(both_invalid.message, core_error.message);
        assert_eq!(both_invalid.classification, core_error.classification);
    }

    #[test]
    fn completion_and_severity_gates_combine() {
        let defaults = TestArgs::parse_from(["security"]).bounds;
        let gate = TestArgs::parse_from(["security", "--fail-incomplete"]).bounds;
        let both =
            TestArgs::parse_from(["security", "--fail-incomplete", "--fail-on", "high"]).bounds;
        let mut report = security::Report::new("hunt");
        assert!(!gate.fails(&report));
        report.completeness.note("partial capture");
        assert!(!defaults.fails(&report));
        assert!(gate.fails(&report));
        report.completeness = security::Completeness::observed();
        report.findings.push(security::Finding::new(
            "test",
            Severity::High,
            "host",
            "summary",
            serde_json::Value::Null,
            "review",
        ));
        assert!(!gate.fails(&report));
        assert!(both.fails(&report));
        report.findings[0].severity = Severity::Low;
        assert!(!both.fails(&report));
        report.findings[0].complete = false;
        assert!(gate.fails(&report));
        assert!(both.fails(&report));
    }

    #[test]
    fn diff_gate_uses_after_severity_and_either_completeness() {
        let defaults = TestArgs::parse_from(["security"]).bounds;
        let both =
            TestArgs::parse_from(["security", "--fail-incomplete", "--fail-on", "high"]).bounds;
        let finding = |severity| {
            security::Finding::new(
                "test",
                severity,
                "host",
                "summary",
                serde_json::Value::Null,
                "review",
            )
        };
        let mut before = security::Report::new("hunt");
        before.findings.push(finding(Severity::High));
        let mut after = security::Report::new("hunt");
        after.findings.push(finding(Severity::Low));
        assert!(!both.fails_diff(&before, &after));
        after.findings[0].severity = Severity::High;
        assert!(both.fails_diff(&before, &after));
        after.findings[0].severity = Severity::Low;
        before.completeness.note("partial capture");
        assert!(!defaults.fails_diff(&before, &after));
        assert!(both.fails_diff(&before, &after));
        before.completeness = security::Completeness::observed();
        after.findings[0].complete = false;
        assert!(both.fails_diff(&before, &after));
    }
}
