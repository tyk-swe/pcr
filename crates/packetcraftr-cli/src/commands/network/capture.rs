// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod arguments;
mod files;
mod frames;
mod rendering;

mod writer;

use self::arguments::Args;
use crate::output::{
    capture::Retention,
    contract::{Command, Format},
};
use crate::{
    errors::CliError,
    filtering,
    system::{Runtime, client, resolve_unique},
};
use packetcraftr_core::clock::{Clock, SystemClock};
use packetcraftr_core::{capture_file, error::Kind};
use packetcraftr_netio as net;
use std::{io, time::Duration};

use self::files::Files;
use self::frames::{Decoding, Destinations};
use crate::command_options::Compression;
use crate::output;
use crate::packet_text::FieldTree;
use packetcraftr::capture::{self as workflow, Control, Event};
use packetcraftr::policy::{CaptureBudget, Policy};
use packetcraftr_core::error::Classified;
use packetcraftr_core::filter::FrameSelector;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};

use crate::output::contract::PublishedType;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "captureAggregateSuccess",
            command: "capture",
            rust_types: &["crate::output::capture::Summary"],
            events: &[],
            example: "examples/documents/output-capture-success.json",
        },
        PublishedType {
            definition: "captureSuccess",
            command: "capture",
            rust_types: &[
                "crate::output::capture::Summary",
                "crate::output::frame::Record",
            ],
            events: &["complete", "frame"],
            example: "examples/documents/output-capture-complete.json",
        },
        PublishedType {
            definition: "projectionStreamSuccess",
            command: "capture",
            rust_types: &[
                "crate::output::projection::Complete",
                "crate::output::projection::RowEvent",
            ],
            events: &["complete", "fields"],
            example: "examples/documents/output-capture-fields-event.json",
        },
    ];

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(settings, self, [
            rotate_bytes: Bytes @ CaptureStorage,
            rotate_interval_ms: Milliseconds @ CaptureStorage,
            rotate_files: Count @ CaptureStorage,
            retention: Policy @ CaptureStorage,
            max_projection_bytes: Bytes @ ResultRetention,
        ]);
        self.timeout.resources(settings);
        self.limits.resources(settings);
        self.budgets.resources(settings);
        self.tree.resources(settings);
    }

    fn run(
        self,
        invocation: &crate::invocation::Invocation,
    ) -> Result<crate::commands::CommandExit, CliError> {
        run(invocation, self).map(|()| crate::commands::CommandExit::SUCCESS)
    }
}

pub(super) fn run(invocation: &crate::invocation::Invocation, args: Args) -> Result<(), CliError> {
    let format = invocation.format;
    let timeout = args.timeout.timeout();
    if timeout > net::deadline::MAX_WAIT || SystemClock.now().checked_add(timeout).is_none() {
        return Err(CliError::classified(net::Error::InvalidCaptureTimeout {
            timeout,
            maximum: net::deadline::MAX_WAIT,
        }));
    }
    let compression = validate_output(&args, format)?;
    let limits = args.limits.into_limits();
    limits.validate().map_err(CliError::classified)?;
    let native = net::capture::NativeSettings {
        buffer_size: args.capture_buffer_bytes,
        timestamp_source: args.timestamp_source.map(Into::into),
        timestamp_precision: args.timestamp_precision.map(Into::into),
    };
    native.validate(&limits).map_err(CliError::classified)?;
    let registry = args.decode.registry()?;
    let projector = crate::field_projection::Projector::prepare(
        &args.fields,
        args.max_projection_bytes,
        &registry,
        Command::Capture,
        format,
    )?;
    if projector
        .as_ref()
        .is_some_and(|projector| projector.requirements().stream_index)
    {
        return Err(CliError::new(
            Kind::Usage,
            "capture --field cannot select stream indices; save the capture and use packetcraftr files read --field",
        ));
    }
    let mut decoding = Decoding::prepare(
        args.dissect,
        projector.is_some(),
        args.filter.as_deref(),
        &registry,
        limits.snap_length,
    )?;
    if let Some(decoding) = decoding.as_mut() {
        decoding.tree = args
            .tree
            .tree
            .then(|| FieldTree::new(Arc::clone(&registry), args.tree.max_tree_bytes));
    }
    // `Decoding` evaluates the same filter itself so a frame is decoded at most once.
    let selector = if decoding.is_none() {
        filtering::optional_frame_selector(args.filter.as_deref(), &registry, limits.snap_length)?
    } else {
        None
    };
    let base_policy = args.budgets.into_policy();
    let policy = match crate::system::load_scope(invocation, &args.scope)? {
        Some(scope) => scope.narrow(&base_policy),
        None => base_policy,
    };
    let files = args
        .write
        .map(|path| {
            files::Files::new(
                invocation,
                files::Options {
                    path,
                    compression,
                    rotate_bytes: args.rotate_bytes,
                    rotate_after: args.rotate_interval_ms.map(Duration::from_millis),
                    max_files: args.rotate_files,
                    retention: args.retention.into(),
                },
                file_limits(&policy),
            )
        })
        .transpose()
        .map_err(CliError::classified)?;
    let interfaces = resolve_unique(invocation, &args.interface, 256)?;
    if format == Format::Pcap && interfaces.len() != 1 {
        return Err(CliError::new(
            Kind::Usage,
            "multiple interfaces require PCAPNG capture output",
        ));
    }
    let request = workflow::Request::new(
        net::capture::GroupRequest {
            interfaces,
            settings: net::capture::Settings {
                filter: args.capture_filter,
                promiscuous: args.promiscuous,
                native,
                ..net::capture::Settings::new(limits)
            },
        },
        timeout,
    );
    drive(
        invocation,
        &client(invocation, registry, policy, Runtime::Capture),
        request,
        Output {
            binary: io::stdout(),
            format,
            compression,
            selector,
            decoding,
            projector,
            files,
        },
    )
}

fn validate_output(args: &Args, format: Format) -> Result<Compression, CliError> {
    let compression = if args.write.is_some() {
        if !matches!(
            format,
            Format::Text | Format::Json | Format::Csv | Format::Ndjson
        ) {
            return Err(CliError::new(
                Kind::Usage,
                "--write requires text, JSON, CSV, or NDJSON reporting",
            ));
        }
        args.compression.for_file()
    } else {
        let compression = args.compression.for_output(format)?;
        if args.rotate_bytes.is_some()
            || args.rotate_interval_ms.is_some()
            || args.rotate_files != 1
            || Retention::from(args.retention) != Retention::Stop
        {
            return Err(CliError::new(
                Kind::Usage,
                "capture rotation requires --write",
            ));
        }
        if format == Format::Json {
            return Err(CliError::new(
                Kind::Usage,
                "JSON capture summaries require --write to retain packet data",
            ));
        }
        compression
    };
    if args.tree.tree && !args.dissect {
        return Err(CliError::from_classification(
            packetcraftr_core::error::Classification::new(
                crate::code::CliTreeRequiresDissect,
                Kind::Usage,
                Some("add --dissect to show each frame's layers as a tree"),
            ),
            "--tree requires --dissect",
            Vec::new(),
        ));
    }
    args.tree.validate_format(format)?;
    if args.dissect && !matches!(format, Format::Text | Format::Ndjson) {
        return Err(CliError::from_classification(
            packetcraftr_core::error::Classification::new(
                crate::code::CliCaptureDecodeFormat,
                Kind::Usage,
                Some("use --output text or --output ndjson for decoded frame output"),
            ),
            "--dissect requires text or NDJSON output",
            Vec::new(),
        ));
    }
    if format == Format::Csv && args.fields.is_empty() {
        return Err(crate::field_projection::missing_fields_error());
    }
    if !args.fields.is_empty() && !matches!(format, Format::Text | Format::Csv | Format::Ndjson) {
        return Err(CliError::from_classification(
            packetcraftr_core::error::Classification::new(
                crate::code::CliCaptureDecodeFormat,
                Kind::Usage,
                Some("use --output text, --output csv, or --output ndjson for field projection"),
            ),
            "--field requires text, CSV, or NDJSON output",
            Vec::new(),
        ));
    }
    Ok(compression)
}

struct Output<W> {
    binary: W,
    format: Format,
    compression: Compression,
    selector: Option<FrameSelector>,
    decoding: Option<Decoding>,
    projector: Option<crate::field_projection::Projector>,
    files: Option<Files>,
}
fn file_limits(policy: &Policy) -> capture_file::Limits {
    let budget = CaptureBudget::new(policy);
    capture_file::Limits {
        max_frames: budget.max_frames(),
        max_bytes: budget.max_bytes(),
    }
}

fn drive<P: packetcraftr::CaptureProviders, W: io::Write + Send + 'static>(
    invocation: &crate::invocation::Invocation,
    client: &packetcraftr::Client<P>,
    request: workflow::Request,
    rendering: Output<W>,
) -> Result<(), CliError> {
    let Output {
        binary,
        format,
        compression,
        selector,
        decoding,
        projector,
        files,
    } = rendering;
    // The selector runs on the capture's thread and the sink on its worker;
    // the capture waits for each answer, so they never contend.
    let decoding = decoding.map(|decoding| Arc::new(Mutex::new(decoding)));
    let destinations = Destinations {
        binary: Some(binary),
        files,
        writer: None,
        projector,
        format,
        compression,
        limits: file_limits(client.policy()),
    };
    let request = match (&decoding, selector) {
        (Some(decoding), _) => {
            let decoding = Arc::clone(decoding);
            request.with_selector(move |number, frame| {
                lock(&decoding)
                    .select(number, frame)
                    .map_err(CliError::into_boundary_error)
            })
        }
        (None, Some(selector)) => request.with_selector(move |number, frame| {
            selector
                .keep(number, frame)
                .map_err(|error| filtering::frame_error(number, error).into_boundary_error())
        }),
        (None, None) => request,
    };
    let (finished, completion) = mpsc::sync_channel(1);
    let mut output = CaptureOutput {
        destinations,
        finished,
        invocation: invocation.clone(),
        decoding,
    };
    let runtime = invocation.output_writer_runtime();
    let sink = packetcraftr::Isolated::new(&runtime, move |(event, control)| {
        output.publish(event, &control)
    })
    .map_err(CliError::classified)?;
    let result = client.capture(request, sink);
    let (report, mut error) = match result {
        Ok(report) => (report, None),
        Err(error) => {
            let cli = CliError::from_classification(
                error.classification(),
                error.to_string(),
                error.causes(),
            )
            .with_context(error.context());
            (*error.report, Some(cli))
        }
    };
    let CompleteOutput {
        files,
        projector,
        error: output_error,
    } = completion
        .recv_timeout(net::capture::CLEANUP_TIMEOUT)
        .unwrap_or_else(|_| CompleteOutput {
            files: None,
            projector: None,
            error: Some(CliError::new(
                Kind::Io,
                "capture output finalization was not confirmed",
            )),
        });
    if let Some(output_error) = output_error {
        error = Some(match error {
            Some(primary) => primary.with_secondary("output finalization", output_error),
            None => output_error,
        });
    }

    let snapshot = output::capture::Snapshot::from((&report, files));
    if let Some(error) = error {
        return Err(error.with_capture(snapshot));
    }
    // A projection that never matched a frame still owes its header.
    if matches!(format, Format::Text | Format::Csv)
        && let Some(projector) = projector
    {
        projector
            .finish(invocation, report.frames_delivered, report.stats.bytes)
            .map_err(|error| error.with_capture(snapshot.clone()))?;
    }
    rendering::render_complete(
        invocation,
        &snapshot.summary,
        report.stats,
        report.diagnostics,
    )
    .map_err(|error| error.with_capture(snapshot))
}

struct CompleteOutput {
    files: Option<output::capture::Files>,
    projector: Option<crate::field_projection::Projector>,
    error: Option<CliError>,
}

struct CaptureOutput<W: io::Write> {
    destinations: Destinations<W>,
    finished: mpsc::SyncSender<CompleteOutput>,
    invocation: crate::invocation::Invocation,
    decoding: Option<Arc<Mutex<Decoding>>>,
}

impl<W: io::Write> CaptureOutput<W> {
    fn publish(
        &mut self,
        event: Event,
        control: &packetcraftr_core::budget::Deadline,
    ) -> Result<Control, packetcraftr_core::error::BoundaryError> {
        use packetcraftr_core::error::BoundaryError;

        control.enforce().map_err(BoundaryError::from_error)?;
        match event {
            Event::Started { sources } => {
                self.destinations.start(sources).map(|()| Control::Continue)
            }
            Event::Frame {
                source_frame,
                elapsed,
                frame,
                ..
            } => self.destinations.frame(
                &self.invocation,
                self.decoding.as_deref(),
                source_frame,
                elapsed,
                frame,
                control,
            ),
        }
    }
}

impl<W: io::Write> Drop for CaptureOutput<W> {
    fn drop(&mut self) {
        let (error, files) = self.destinations.finish();
        let _ = self.finished.send(CompleteOutput {
            files,
            projector: self.destinations.projector.take(),
            error,
        });
    }
}

fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
