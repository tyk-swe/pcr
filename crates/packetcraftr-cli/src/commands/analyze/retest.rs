// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::{Path, PathBuf};

use clap::Args;
use packetcraftr_core::error::Kind;
use packetcraftr_core::security::{bundle, diff};

use crate::commands::security::{Bounds, input, invalid, read, source};
use crate::commands::{CommandExit, Generate};
use crate::errors::CliError;
use crate::output::contract::Format;
use crate::terminal::emit_stdout_document;

pub(crate) const PLAN_AFTER_LONG_HELP: &str = r"Build an ordered checklist of commands and recorded digests from an engagement journal. With --bundle, verify the journal head. Failure gates evaluate journaled commands supported by analyze report. At least one such result is required, and every distinct result of those commands must have a file with matching bytes. All records still appear in the checklist. The combined bytes read from input files must fit within --max-result-bytes.

Example:
  packetcraftr analyze retest-plan --journal journal.json --bundle bundle.json";

#[derive(Debug, Args)]
pub(crate) struct RetestPlan {
    /// Engagement journal to turn into a retest checklist.
    #[arg(long)]
    journal: PathBuf,
    /// Evidence bundle that must be anchored to the journal head.
    #[arg(long)]
    bundle: Option<PathBuf>,
    #[command(flatten)]
    bounds: Bounds,
}

pub(crate) const FINDINGS_AFTER_LONG_HELP: &str = r"Compare findings from two aggregate JSON results by rule and subject. Repeated findings keep their multiplicity, a severity change is reported separately from presence, and coverage is never inferred: this compares the supplied reports, it does not rerun either assessment. The shared --fail-on gate checks the after report and --fail-incomplete checks either report

Example:
  packetcraftr analyze findings-diff before.json after.json";

pub(crate) const BUNDLE_AFTER_LONG_HELP: &str = r"Parse and validate a packetcraftr.bundle/v1 Evidence bundle: its kind must match the embedded report, its sources must match the report exactly, and its inputs digest must recompute. Each optional result file is also required to match a bundle source by SHA-256. Sources without a supplied file are counted as unverified, because their bytes are not embedded in the bundle. The shared failure gates check the embedded report

Example:
  packetcraftr analyze bundle-verify bundle.json scan.json Hunt.json";

#[derive(Debug, Args)]
pub(crate) struct FindingsDiff {
    /// Earlier aggregate JSON result.
    before: PathBuf,
    /// Later aggregate JSON result.
    after: PathBuf,
    #[command(flatten)]
    bounds: Bounds,
}

#[derive(Debug, Args)]
pub(crate) struct BundleVerify {
    /// Evidence bundle JSON file.
    bundle: PathBuf,
    /// Files whose exact bytes must appear among the bundle sources.
    results: Vec<PathBuf>,
    #[command(flatten)]
    bounds: Bounds,
}

fn require_text(format: Format, command: &str) -> Result<(), CliError> {
    if format != Format::Text {
        return Err(CliError::new(
            Kind::Usage,
            format!("{command} prints text only, not --output {format}"),
        ));
    }
    Ok(())
}

fn journaled_gate_fails(
    invocation: &crate::invocation::Invocation,
    journal: &packetcraftr_core::security::journal::Journal,
    bundle: &bundle::Bundle,
    bounds: &Bounds,
) -> Result<bool, CliError> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut results: BTreeMap<&str, (&str, Vec<&Path>)> = BTreeMap::new();
    for record in journal
        .records
        .iter()
        .filter(|record| input::supports_report(&record.command))
    {
        let digest = record.result_sha256.as_str();
        let (command, _) = results
            .entry(digest)
            .or_insert((&record.command, Vec::new()));
        if *command != record.command {
            return Err(invalid(format!(
                "journal sha256 {digest} names different commands"
            )));
        }
    }
    if results.is_empty() {
        return Err(invalid(
            "failure gates require at least one journaled result supported by analyze report",
        ));
    }
    let mut seen_sources = BTreeSet::new();
    for entry in &bundle.sources {
        let path = Path::new(&entry.path);
        let digest = entry.sha256.as_str();
        let Some((_, paths)) = results.get_mut(digest) else {
            continue;
        };
        if !crate::input::is_stdin_path(path) && seen_sources.insert((digest, path)) {
            paths.push(path);
        }
    }
    let missing = results
        .values()
        .filter(|(_, paths)| paths.is_empty())
        .count();
    if missing != 0 {
        return Err(invalid(format!(
            "bundle lacks a file source for {missing} journaled result(s)"
        )));
    }
    let mut remaining = bounds.max_result_bytes;
    let mut fails = false;
    for (digest, (command, paths)) in results {
        let bytes = read_matching_result(invocation, &paths, digest, &mut remaining)?;
        let report = input::report(&bytes)?;
        if report.kind != command {
            return Err(invalid(format!(
                "journal command does not match result {} with sha256 {digest}",
                report.kind
            )));
        }
        fails |= bounds.fails(&report);
    }
    Ok(fails)
}

fn read_matching_result(
    invocation: &crate::invocation::Invocation,
    paths: &[&Path],
    digest: &str,
    remaining: &mut usize,
) -> Result<Vec<u8>, CliError> {
    let mut failure = None;
    for path in paths {
        let bytes = match crate::input::read_bounded_file_allow_empty(
            &invocation.control,
            path,
            *remaining,
            crate::input::InputKind::SecurityDocument,
        ) {
            Ok(bytes) => bytes,
            Err(error) if error.classification.kind == Kind::Io => {
                failure = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        };
        *remaining -= bytes.len();
        if source(path, &bytes).sha256 == digest {
            return Ok(bytes);
        }
        failure = Some(invalid(format!(
            "bundle source {} does not match its journaled sha256",
            path.display()
        )));
    }
    Err(failure.unwrap_or_else(|| invalid(format!("no file source for sha256 {digest}"))))
}

fn severities(values: &[packetcraftr_core::security::Severity]) -> String {
    values
        .iter()
        .map(|value| format!("{value:?}").to_lowercase())
        .collect::<Vec<_>>()
        .join(",")
}

impl Generate for FindingsDiff {
    fn generate(
        self,
        invocation: &crate::invocation::Invocation,
        _: fn() -> clap::Command,
    ) -> Result<CommandExit, CliError> {
        let format = invocation.format;
        require_text(format, "findings-diff")?;
        input::validate_stdin_sources([self.before.as_path(), self.after.as_path()])?;
        let before = input::report(&read(
            invocation,
            &self.before,
            self.bounds.max_result_bytes,
        )?)?;
        let after = input::report(&read(
            invocation,
            &self.after,
            self.bounds.max_result_bytes,
        )?)?;
        let diff = diff::diff_reports(&before, &after);
        let mut text = format!(
            "before_kind={} after_kind={} new={} still_present={} fixed={} severity_changed={}\n",
            before.kind,
            after.kind,
            diff.new_findings.len(),
            diff.still_present.len(),
            diff.fixed.len(),
            diff.severity_changed.len(),
        );
        for (label, rows) in [
            ("new", &diff.new_findings),
            ("still_present", &diff.still_present),
            ("fixed", &diff.fixed),
            ("severity_changed", &diff.severity_changed),
        ] {
            for row in rows {
                text.push_str(&format!(
                    "{label} rule={} subject={} before={} after={} before_severities={} after_severities={}\n",
                    row.key.rule_id,
                    row.key.subject,
                    row.before,
                    row.after,
                    severities(&row.before_severities),
                    severities(&row.after_severities),
                ));
            }
        }
        emit_stdout_document(invocation, &text)?;
        Ok(CommandExit::status(u8::from(
            self.bounds.fails_diff(&before, &after),
        )))
    }
}

impl Generate for BundleVerify {
    fn generate(
        self,
        invocation: &crate::invocation::Invocation,
        _: fn() -> clap::Command,
    ) -> Result<CommandExit, CliError> {
        let format = invocation.format;
        require_text(format, "bundle-verify")?;
        input::validate_stdin_sources(
            std::iter::once(&self.bundle)
                .chain(self.results.iter())
                .map(PathBuf::as_path),
        )?;
        let bytes = read(invocation, &self.bundle, bundle::MAX_BUNDLE_DOCUMENT_BYTES)?;
        let bundle = bundle::Bundle::parse(&bytes).map_err(CliError::classified)?;
        let mut matched_sources = std::collections::BTreeSet::new();
        for path in &self.results {
            let bytes = read(invocation, path, self.bounds.max_result_bytes)?;
            let supplied = source(path, &bytes);
            let matching: Vec<usize> = bundle
                .sources
                .iter()
                .enumerate()
                .filter(|(_, source)| source.sha256 == supplied.sha256)
                .map(|(index, _)| index)
                .collect();
            if matching.is_empty() {
                return Err(invalid(format!(
                    "result {} with sha256 {} is not a bundle source",
                    path.display(),
                    supplied.sha256
                )));
            }
            matched_sources.extend(matching);
        }
        let scope = bundle.scope.as_ref().map_or_else(
            || "-".to_owned(),
            |scope| format!("{}:{}", scope.label, scope.digest),
        );
        emit_stdout_document(
            invocation,
            &format!(
                "bundle schema={} kind={} tool_version={} sources={} inputs_digest={} scope={scope} matched={} unverified_sources={} valid=true\n",
                bundle.schema,
                bundle.kind,
                bundle.tool_version,
                bundle.sources.len(),
                bundle.inputs_digest,
                matched_sources.len(),
                bundle.sources.len() - matched_sources.len(),
            ),
        )?;
        Ok(CommandExit::status(u8::from(
            self.bounds.fails(&bundle.report),
        )))
    }
}

impl Generate for RetestPlan {
    fn generate(
        self,
        invocation: &crate::invocation::Invocation,
        _: fn() -> clap::Command,
    ) -> Result<CommandExit, CliError> {
        require_text(invocation.format, "retest-plan")?;
        input::validate_stdin_sources(
            std::iter::once(&self.journal)
                .chain(self.bundle.iter())
                .map(PathBuf::as_path),
        )?;
        let journal_bytes = read(
            invocation,
            &self.journal,
            packetcraftr_core::security::journal::MAX_JOURNAL_DOCUMENT_BYTES,
        )?;
        let journal = packetcraftr_core::security::journal::Journal::parse(&journal_bytes)
            .map_err(CliError::classified)?;
        if self.bundle.is_none() && self.bounds.has_failure_gates() {
            return Err(invalid(
                "--fail-on and --fail-incomplete require --bundle so gates can bind to journaled sources",
            ));
        }
        let bundle_fails = if let Some(bundle_path) = &self.bundle {
            let bundle_bytes = read(invocation, bundle_path, bundle::MAX_BUNDLE_DOCUMENT_BYTES)?;
            let bundle = bundle::Bundle::parse(&bundle_bytes).map_err(CliError::classified)?;
            let anchored_head = bundle
                .report
                .measurements
                .get("journal_head")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| invalid("bundle is not anchored to a journal head"))?;
            if anchored_head != journal.head() {
                return Err(invalid(
                    "bundle journal head does not match the supplied journal",
                ));
            }
            if self.bounds.has_failure_gates() {
                journaled_gate_fails(invocation, &journal, &bundle, &self.bounds)?
            } else {
                false
            }
        } else {
            false
        };
        let mut text = format!(
            "retest_plan journal_label={} journal_head={} records={} bundle_anchored={} arguments_recorded=false\n",
            journal.label,
            journal.head(),
            journal.records.len(),
            self.bundle.is_some(),
        );
        for record in &journal.records {
            text.push_str(&format!(
                "step={} rerun_command={} result_sha256={} scope_digest={} plan_digest={}\n",
                record.sequence,
                record.command,
                record.result_sha256,
                record.scope_digest.as_deref().unwrap_or("-"),
                record.plan_digest.as_deref().unwrap_or("-"),
            ));
        }
        text.push_str(
            "note: rerun each named command with its engagement inputs, then compare with analyze findings-diff\n",
        );
        if text.len() > self.bounds.max_result_bytes {
            return Err(CliError::classified(
                packetcraftr_core::security::Error::Limit {
                    field: "max_result_bytes",
                    limit: self.bounds.max_result_bytes,
                },
            ));
        }
        emit_stdout_document(invocation, &text)?;
        Ok(CommandExit::status(u8::from(bundle_fails)))
    }
}
