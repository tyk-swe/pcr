// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod arguments;
pub(in crate::commands) mod output;
mod rendering;

use std::path::Path;

use packetcraftr_core::analysis::{self, forwarding};
use packetcraftr_core::error::{Classification, Kind};
use packetcraftr_core::filter::Filter;

use self::arguments::Args;
use crate::command_options::OfflineCaptureLimits;
use crate::commands::CommandExit;
use crate::commands::offline_analysis::{self, AnalysisSetup};
use crate::errors::CliError;
use crate::filtering::{self, Capabilities};
use crate::input::{is_stdin_path, open_capture_hashed};
use crate::output::capture::CaptureSource;

const VERDICT_NOT_PASS: u8 = 1;

use crate::output::contract::PublishedType;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "verifyForwardingSuccess",
            command: "verify-forwarding",
            rust_types: &["crate::commands::analyze::verify_forwarding::output::Report"],
            events: &[],
            example: "examples/documents/output-verify-forwarding-success.json",
        },
        PublishedType {
            definition: "verifyForwardingStreamSuccess",
            command: "verify-forwarding",
            rust_types: &["crate::commands::analyze::verify_forwarding::output::Report"],
            events: &["complete"],
            example: "examples/documents/output-verify-forwarding-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn run_time(&self) -> Option<&dyn crate::command_options::Bounded> {
        Some(&self.limits)
    }

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(settings, self, [
            max_field_bytes: Bytes @ ObservationCollection preset(16384, 65536),
            max_evidence_bytes: Bytes @ ObservationCollection preset(8388608, 67108864),
            max_details: Count @ ResultRetention preset(64, 256),
            max_detail_bytes: Bytes @ ResultRetention preset(1048576, 4194304),
            max_scratch_bytes: Bytes @ Comparison preset(16777216, 134217728),
        ]);
        self.limits.resources(
            settings,
            crate::command_options::AnalysisStages {
                tcp: false,
                index: crate::resources::Enabled::StreamIndex,
                provenance: false,
            },
        );
    }

    fn run(
        self,
        invocation: &crate::invocation::Invocation,
    ) -> Result<crate::commands::CommandExit, CliError> {
        run(invocation, self)
    }
}

pub(super) fn run(
    invocation: &crate::invocation::Invocation,
    arguments: Args,
) -> Result<CommandExit, CliError> {
    let format = invocation.format;
    let stream = &invocation.output;
    if arguments.profile_digest && format != crate::output::contract::Format::Text {
        return Err(CliError::from_classification(
            Classification::new(
                crate::code::CliOutputFormat,
                Kind::Usage,
                Some("use --output text with --profile-digest"),
            ),
            format!("--profile-digest prints text only, not --output {format}"),
            Vec::new(),
        ));
    }
    if is_stdin_path(&arguments.ingress) && is_stdin_path(&arguments.egress) {
        return Err(CliError::from_classification(
            Classification::new(
                crate::code::CliInputSource,
                Kind::Usage,
                Some("pipe one capture to stdin and name the other's path"),
            ),
            "ingress and egress cannot both read stdin",
            Vec::new(),
        ));
    }
    let prepared = offline_analysis::prepare(arguments.limits, None, &arguments.decode)?;
    let rules = forwarding::Rules::compile_declarations(
        forwarding::Declarations {
            identity: &arguments.identity,
            preserve: &arguments.preserve,
            preserve_presence: &arguments.preserve_presence,
            expect: &arguments.expect,
            expect_absent: &arguments.expect_absent,
        },
        &prepared.registry,
        arguments.max_field_bytes,
    )
    .map_err(CliError::classified)?;
    let ingress_filter = compile_selection(arguments.ingress_filter.as_deref(), &prepared)?;
    let egress_filter = compile_selection(arguments.egress_filter.as_deref(), &prepared)?;
    invocation.stream_index_needed(
        rules.requirements().stream_index
            || [&ingress_filter, &egress_filter]
                .into_iter()
                .flatten()
                .any(|filter| filter.requirements().stream_index),
    );

    let collection = Collection {
        invocation,
        prepared: &prepared,
        rules: &rules,
        limits: prepared.capture_limits,
        max_evidence_bytes: arguments.max_evidence_bytes,
    };
    let (ingress, ingress_source, ingress_truncation) = collection.collect(
        forwarding::Side::Ingress,
        &arguments.ingress,
        ingress_filter.as_ref(),
    )?;
    let (egress, egress_source, egress_truncation) = collection.collect(
        forwarding::Side::Egress,
        &arguments.egress,
        egress_filter.as_ref(),
    )?;
    let truncation_diagnostics = [
        ("ingress", ingress_truncation),
        ("egress", egress_truncation),
    ]
    .into_iter()
    .filter_map(|(side, notice)| {
        notice.map(|notice| crate::input::labeled_truncation_diagnostic(side, notice))
    })
    .collect::<Vec<_>>();
    let deadline = invocation.control.deadline.clone();
    let report = forwarding::verify_with_limits(
        &rules,
        ingress,
        egress,
        forwarding::Limits {
            max_details: arguments.max_details,
            max_detail_bytes: arguments.max_detail_bytes,
            max_scratch_bytes: arguments.max_scratch_bytes,
        },
        Some(&invocation.control.cancellation),
        deadline.as_deref(),
    )
    .map_err(CliError::classified)?;
    let exit = match report.verdict {
        forwarding::Verdict::Pass => CommandExit::SUCCESS,
        forwarding::Verdict::Fail | forwarding::Verdict::Inconclusive => {
            CommandExit::status(VERDICT_NOT_PASS)
        }
    };
    rendering::render(
        invocation,
        format,
        stream,
        &report,
        &arguments,
        forwarding::Sided {
            ingress: ingress_source,
            egress: egress_source,
        },
        truncation_diagnostics,
    )?;
    if arguments.profile_digest {
        let (digest, lines) = middlebox_profile(&report.violated_checks);
        crate::terminal::write_stdout_line(
            invocation,
            format_args!("middlebox_profile_digest={digest}"),
        )?;
        for line in lines {
            crate::terminal::write_stdout_line(invocation, format_args!("{line}"))?;
        }
    }
    Ok(exit)
}

fn middlebox_profile(checks: &[forwarding::ViolatedCheck]) -> (String, Vec<String>) {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for violated in checks {
        *counts
            .entry((
                format!("{:?}", violated.check.kind),
                violated.check.field.clone(),
            ))
            .or_default() += violated.count;
    }
    let mut canonical = "packetcraftr.middlebox-profile/v1\n".to_owned();
    let mut lines = Vec::new();
    for ((kind, field), count) in &counts {
        canonical.push_str(&format!("{kind} {field} {count}\n"));
        lines.push(format!(
            "middlebox_rewrite kind={kind} field={field} count={count}"
        ));
    }
    (
        packetcraftr_core::field::hex::compact_hex(&Sha256::digest(canonical.as_bytes())),
        lines,
    )
}

fn compile_selection(
    source: Option<&str>,
    prepared: &AnalysisSetup,
) -> Result<Option<Filter>, CliError> {
    source
        .map(|source| {
            filtering::compile(source, &prepared.registry, Capabilities::stream_capable())
        })
        .transpose()
}

/// What collecting either side's evidence shares: the invocation, the
/// analysis setup, the forwarding rules, and the reader and evidence bounds.
struct Collection<'a> {
    invocation: &'a crate::invocation::Invocation,
    prepared: &'a AnalysisSetup,
    rules: &'a forwarding::Rules,
    limits: OfflineCaptureLimits,
    max_evidence_bytes: usize,
}

impl Collection<'_> {
    /// Reads `path` as `side`'s capture, keeping the physical packets
    /// `filter` selects.
    fn collect(
        &self,
        side: forwarding::Side,
        path: &Path,
        filter: Option<&Filter>,
    ) -> Result<
        (
            forwarding::SideInput,
            CaptureSource,
            Option<packetcraftr_core::capture_file::TruncationNotice>,
        ),
        CliError,
    > {
        let Self {
            invocation,
            prepared,
            rules,
            limits,
            max_evidence_bytes,
        } = *self;
        let (mut reader, fingerprint) = open_capture_hashed(&invocation.control, path, limits)?;
        // Select physical packets in the callback: pipeline filters also see
        // reconstructed datagrams, whose provenance this report cannot represent.
        let mut options = prepared.options(invocation);
        let mut requirements = rules.requirements();
        if let Some(filter) = filter {
            requirements = requirements.union(filter.requirements());
        }
        options.plan = analysis::Plan::physical(requirements);
        let mut collector = forwarding::Collector::new(rules, side, max_evidence_bytes);
        let summary = analysis::run(&mut reader, prepared.registry.clone(), &options, |record| {
            if let Some(filter) = filter
                && !filter
                    .matches(&record.physical_context())
                    .map_err(|error| CliError::classified(error).into_boundary_error())?
            {
                return Ok(());
            }
            collector
                .observe(&record)
                .map_err(|error| CliError::classified(error).into_boundary_error())
        })
        .map_err(CliError::classified)?;
        invocation.check()?;
        let truncation = reader.truncation_notice();
        Ok((
            forwarding::SideInput {
                frames_read: summary.frames_read,
                observations: collector.into_observations(),
                input_truncated: truncation.is_some(),
            },
            fingerprint.finish(),
            truncation,
        ))
    }
}

#[cfg(test)]
mod profile_tests {
    use super::middlebox_profile;
    use packetcraftr_core::analysis::forwarding::{Check, CheckKind, ViolatedCheck};

    #[test]
    fn middlebox_profile_is_order_independent_and_field_sensitive() {
        fn violated(kind: CheckKind, field: &str, count: usize) -> ViolatedCheck {
            ViolatedCheck {
                check: Check {
                    kind,
                    field: field.to_owned(),
                    value: None,
                },
                count,
            }
        }
        let first = middlebox_profile(&[
            violated(CheckKind::Preserve, "ipv4.ttl", 2),
            violated(CheckKind::Expect, "ipv4.destination", 1),
        ]);
        let reordered = middlebox_profile(&[
            violated(CheckKind::Expect, "ipv4.destination", 1),
            violated(CheckKind::Preserve, "ipv4.ttl", 2),
        ]);
        assert_eq!(first, reordered);
        let changed = middlebox_profile(&[violated(CheckKind::Preserve, "ipv4.dscp_ecn", 1)]);
        assert_ne!(first.0, changed.0);
    }
}
