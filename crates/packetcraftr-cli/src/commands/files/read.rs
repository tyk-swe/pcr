// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod arguments;
mod capture_output;
mod normalize;
pub(in crate::commands) mod output;
mod projection;
mod records;
mod rendering;
mod selection;
use crate::output::contract::Format;

use std::io;
use std::sync::Arc;

use packetcraftr_core::error::Classification;
use packetcraftr_core::error::Kind;

use self::arguments::Args;
use crate::errors::CliError;
use crate::input::{emit_truncation_warning_stderr, open_capture};
use crate::packet_text::FieldTree;

use capture_output::CaptureOutput;
use selection::{Selection, prepare_decoding};

use crate::output::contract::PublishedType;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "projectionAggregateSuccess",
            command: "read",
            rust_types: &["crate::output::projection::Report"],
            events: &[],
            example: "examples/documents/output-read-fields-success.json",
        },
        PublishedType {
            definition: "readSuccess",
            command: "read",
            rust_types: &[
                "crate::commands::files::read::output::Event",
                "crate::output::frame::Record",
            ],
            events: &["complete", "frame"],
            example: "examples/documents/output-read-complete.json",
        },
        PublishedType {
            definition: "projectionStreamSuccess",
            command: "read",
            rust_types: &[
                "crate::output::projection::Complete",
                "crate::output::projection::RowEvent",
            ],
            events: &["complete", "fields"],
            example: "examples/documents/output-read-fields-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(settings, self, [
            max_projection_bytes: Bytes @ ResultRetention if !self.fields.is_empty(),
        ]);
        self.limits.resources(settings);
        self.tree.resources(settings);
    }

    fn run(
        self,
        invocation: &crate::invocation::Invocation,
    ) -> Result<crate::commands::CommandExit, CliError> {
        run(invocation, self).map(|()| crate::commands::CommandExit::SUCCESS)
    }
}

pub(super) fn run(
    invocation: &crate::invocation::Invocation,
    arguments: Args,
) -> Result<(), CliError> {
    let format = invocation.format;
    let stream = &invocation.output;
    let compression = arguments.compression.for_output(format)?;
    if !arguments.fields.is_empty() {
        return projection::run(invocation, arguments);
    }
    if matches!(format, Format::Json | Format::Csv) {
        return Err(crate::field_projection::missing_fields_error());
    }
    let Args {
        fields: _,
        max_projection_bytes: _,
        compression: _,
        path,
        limits,
        epoch,
        selection,
        filter,
        normalize,
        dissect,
        tree,
        decode,
    } = arguments;
    let limits = limits.limits()?;
    let bounds = epoch.resolve()?;
    let selection = selection.resolve()?;
    validate_dissect_format(dissect, format)?;
    if tree.tree && !dissect {
        return Err(CliError::from_classification(
            Classification::new(
                crate::code::CliTreeRequiresDissect,
                Kind::Usage,
                Some("add --dissect to show each frame's layers as a tree"),
            ),
            "--tree requires --dissect",
            Vec::new(),
        ));
    }
    tree.validate_format(format)?;
    let capture_output = CaptureOutput::resolve(normalize, format)?;
    let registry = decode.registry()?;
    let decoding = prepare_decoding(
        filter.as_deref(),
        dissect,
        &registry,
        limits.reader_bounds().max_frame_bytes,
    )?;
    let mut tree = tree
        .tree
        .then(|| FieldTree::new(Arc::clone(&registry), tree.max_tree_bytes));
    let mut reader = open_capture(&invocation.control, &invocation.output, &path, limits)?;
    let selection = Selection {
        bounds,
        frames: &selection,
        decoding: decoding.as_ref(),
    };
    if let Some(output) = capture_output {
        output.validate_input(reader.format())?;
        let stdout = io::stdout();
        output.write_stdout(
            &mut reader,
            limits,
            selection,
            compression,
            stdout.lock(),
            &invocation.control,
        )?;
        return emit_truncation_warning_stderr(reader.truncation_notice());
    }
    let mut run = |invocation: &crate::invocation::Invocation| {
        records::run(
            invocation,
            &mut reader,
            limits,
            selection,
            format,
            stream,
            tree.as_mut(),
        )
    };
    if format == Format::Text && stream.batches_records() {
        return crate::terminal::batched(invocation, run);
    }
    run(invocation)
}

pub(super) fn emit_empty_notice(frames_read: u64) -> Result<(), CliError> {
    if frames_read == 0 {
        return crate::terminal::emit_stderr_message("capture contains 0 frames");
    }
    let noun = if frames_read == 1 { "frame" } else { "frames" };
    crate::terminal::emit_stderr_message(&format!(
        "0 of {frames_read} {noun} matched the active filter or selection; relax --filter, --frames, --every, --start-epoch, or --stop-epoch"
    ))
}

fn validate_dissect_format(dissect: bool, format: Format) -> Result<(), CliError> {
    if dissect && !matches!(format, Format::Text | Format::Ndjson) {
        return Err(CliError::from_classification(
            Classification::new(
                crate::code::CliDissectUnsupportedFormat,
                Kind::Usage,
                Some("use --output text or --output ndjson to show the layer stack"),
            ),
            format!("--dissect has no effect on {format} output"),
            Vec::new(),
        ));
    }
    Ok(())
}
