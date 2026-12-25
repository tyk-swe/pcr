// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod arguments;
mod conversion;
pub(in crate::commands) mod output;
mod rendering;

use crate::command_options::Bounded as _;
use crate::output::envelope::Published;
use packetcraftr_core::clock::SystemClock;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use packetcraftr::clock::Clock;
use packetcraftr::replay::{
    Event, FrameEvidence, Request, Source,
    routing::{self, Routing, Rule},
};
use packetcraftr::route;
use packetcraftr::{PacketProviders, Sink};
use packetcraftr_core::capture_file as capture;
use packetcraftr_core::capture_file::{Limits, Reader, Writer, compression};
use packetcraftr_core::error::{BoundaryError, Classified, Kind};

use self::arguments::Args;
use crate::capture_output::{SourceCaptureWriter, finish_compressed_output, stream_capture_error};
use crate::command_options::{InterfaceSelector, OfflineCaptureLimitsArgs};
use crate::errors::CliError;
use crate::filtering;
use crate::input::open_capture_file;
use crate::invocation::StreamEncoder;
use crate::output::envelope::source_causes;
use crate::output::{contract::Format, stream::EncodeError};
use crate::publication::emit_published;
use crate::terminal::WriteError;
use conversion::{max_gap, timing};

struct ReplayRun {
    client: crate::system::Client,
    request: Request<io::BufReader<std::fs::File>>,
    filtered: bool,
    plan: Option<crate::system::PlanSummary>,
    truncation: Option<capture::TruncationNotice>,
}

use crate::output::contract::PublishedType;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "replaySuccess",
            command: "replay",
            rust_types: &["crate::commands::network::replay::output::Report"],
            events: &[],
            example: "examples/documents/output-replay-bit-rate-success.json",
        },
        PublishedType {
            definition: "replayFrameSuccess",
            command: "replay",
            rust_types: &[
                "crate::commands::network::replay::output::Frame",
                "crate::commands::network::replay::output::Report",
            ],
            events: &["complete", "frame"],
            example: "examples/documents/output-replay-complete.json",
        },
    ];

    fn run_time(&self) -> Option<&dyn crate::command_options::Bounded> {
        Some(&self.duration)
    }

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(settings, self, [max_gap_ms: Milliseconds @ Operation]);
        self.duration.resources(settings);
        self.reader.resources(settings);
        self.policy.resources(settings);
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
    let ReplayRun {
        client,
        request,
        filtered,
        plan,
        truncation,
    } = prepare(invocation, &arguments)?;
    if let Some(plan) = &plan
        && crate::system::enforce_plan_gate(invocation, &arguments.gate, "replay", Some(plan))?
    {
        return crate::input::emit_truncation_warning_stderr(truncation);
    }
    match format {
        Format::Text => replay_text(
            invocation,
            &client,
            request,
            filtered,
            stream.presentation(),
            truncation,
        ),
        Format::Json => replay_aggregate(invocation, &client, request, truncation),
        Format::Ndjson => replay_stream(invocation, &client, request, truncation),
        Format::Pcap => replay_capture(
            invocation,
            &client,
            request,
            CaptureSettings {
                format: capture::Format::Pcap,
                compression,
            },
            truncation,
        ),
        Format::PcapNg => replay_capture(
            invocation,
            &client,
            request,
            CaptureSettings {
                format: capture::Format::PcapNg,
                compression,
            },
            truncation,
        ),
        other => other.unreachable(),
    }
}

fn prepare(
    invocation: &crate::invocation::Invocation,
    arguments: &Args,
) -> Result<ReplayRun, CliError> {
    let policy = crate::system::resolve_policy(invocation, arguments.policy.clone())?;
    let capture_limits = OfflineCaptureLimitsArgs {
        max_frames: policy.max_packets_per_operation,
        max_bytes: policy.max_bytes_per_operation,
        reader: arguments.reader,
    };
    let capture_limits = capture_limits.limits()?;
    let timing = timing(arguments)?;
    let registry = packetcraftr_core::protocol::builtin::registry();
    let max_frame_bytes = capture_limits.reader_bounds().max_frame_bytes;
    let filter = filtering::optional_frame_selector(
        arguments.filter.as_deref(),
        &registry,
        max_frame_bytes,
    )?;
    let rule_count = arguments.interface_maps.len() + arguments.filter_maps.len();
    if rule_count > routing::MAX_RULES {
        return Err(routing::Error::TooMany { count: rule_count }.into());
    }
    let fallback = arguments
        .interface
        .as_ref()
        .map(crate::command_options::Selector::get)
        .transpose()?
        .map(route::Interface::from);
    let interface = |text: &str| InterfaceSelector::parse(text).map(route::Interface::from);
    let mut rules = Vec::with_capacity(rule_count);
    for mapping in &arguments.interface_maps {
        rules.push(Rule::parse_source(mapping, interface)?);
    }
    for mapping in &arguments.filter_maps {
        rules.push(Rule::parse_filter(
            mapping,
            |expression| filtering::frame_selector(expression, &registry, max_frame_bytes),
            interface,
        )?);
    }
    let routing = Routing::new(rules, fallback.clone())?;
    policy.validate().map_err(CliError::classified)?;
    let limits = packetcraftr::replay::Limits::from_policy(
        &policy,
        capture_limits.reader_bounds().max_frame_bytes,
        arguments.duration.max_duration(),
    );
    limits.validate().map_err(CliError::classified)?;
    let options = packetcraftr::replay::Options {
        repeat: arguments.repeat,
        inter_pass_delay: Duration::from_millis(arguments.inter_pass_delay_ms),
        link_mode: arguments.link_mode.into(),
        timing,
        max_gap: max_gap(arguments)?,
        limits,
        allow_permissive_live: arguments.allow_permissive_live,
    };
    options.validate().map_err(CliError::classified)?;
    let mut input = open_capture_file(&invocation.control, &arguments.path, capture_limits)?;
    let reader = crate::input::snapshot_capture(
        &invocation.control,
        &mut input,
        capture_limits,
        capture::Limits {
            max_frames: limits.max_source_frames,
            max_bytes: capture_limits.reader_bounds().max_decoded_bytes,
        },
    )?;
    let truncation = input.truncation_notice();
    let filtered = filter.is_some();
    let mut reader = reader;
    let plan = if arguments.gate.plan_only || arguments.gate.plan_digest.is_some() {
        Some(replay_plan_summary(
            arguments,
            &policy,
            &timing,
            &fallback,
            &mut reader,
        )?)
    } else {
        None
    };
    let mut request = Request::new(Source::seekable(reader), routing, options);
    request.filter = filter;
    Ok(ReplayRun {
        client: crate::system::client(invocation, registry, policy, crate::system::Runtime::Client),
        request,
        filtered,
        plan,
        truncation,
    })
}

fn replay_plan_summary(
    arguments: &Args,
    policy: &packetcraftr::policy::Policy,
    timing: &packetcraftr::replay::Timing,
    fallback: &Option<route::Interface>,
    reader: &mut capture::Reader<io::BufReader<std::fs::File>>,
) -> Result<crate::system::PlanSummary, CliError> {
    use sha2::{Digest, Sha256};

    let policy_digest = policy.digest();
    let timing_line = match timing {
        packetcraftr::replay::Timing::Original => "original".to_owned(),
        packetcraftr::replay::Timing::Scaled(value) => format!("scaled:{}", value.to_bits()),
        packetcraftr::replay::Timing::FixedRate(value) => {
            format!("fixed_rate:{}", value.to_bits())
        }
        packetcraftr::replay::Timing::BitRate(value) => format!("bit_rate:{value}"),
        packetcraftr::replay::Timing::Immediate => "immediate".to_owned(),
        other => format!("{other:?}"),
    };
    let fallback_line = match fallback {
        None => "-".to_owned(),
        Some(route::Interface::Name(name)) => format!("name:{name}"),
        Some(route::Interface::Index(index)) => format!("index:{index}"),
        Some(route::Interface::Id(id)) => format!("id:{}#{}", id.name, id.index),
    };
    let mut hasher = Sha256::new();
    hasher.update(
        format!(
            "packetcraftr.replay-plan/v2\npolicy={policy_digest}\nrepeat={}\ninter_pass_delay_ms={}\nmax_duration_ms={}\nlink_mode={:?}\ntiming={timing_line}\nmax_gap_ms={}\nallow_permissive_live={}\n",
            arguments.repeat,
            arguments.inter_pass_delay_ms,
            arguments.duration.max_duration().as_millis(),
            arguments.link_mode,
            arguments
                .max_gap_ms
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
            arguments.allow_permissive_live,
        )
        .as_bytes(),
    );
    let routing = serde_json::json!([
        arguments.filter,
        fallback_line,
        arguments.interface_maps,
        arguments.filter_maps,
    ]);
    hasher.update(routing.to_string().as_bytes());
    hasher.update(b"\n");
    let mut frames: u64 = 0;
    let mut wire_bytes: u64 = 0;
    while let Some(frame) = reader.next_exact_frame().map_err(CliError::classified)? {
        let timestamp = match frame.timestamp {
            None => "-".to_owned(),
            Some(value) => match value.duration_since(std::time::SystemTime::UNIX_EPOCH) {
                Ok(elapsed) => format!("+{}.{:09}", elapsed.as_secs(), elapsed.subsec_nanos()),
                Err(error) => {
                    let elapsed = error.duration();
                    format!("-{}.{:09}", elapsed.as_secs(), elapsed.subsec_nanos())
                }
            },
        };
        hasher.update(
            format!(
                "frame ts={timestamp} link={} interface={} direction={:?} captured={} original={}\n",
                frame.link_type,
                frame
                    .interface
                    .map_or_else(|| "-".to_owned(), |value| value.to_string()),
                frame.direction,
                frame.captured_length(),
                frame.original_length(),
            )
            .as_bytes(),
        );
        let length = u64::try_from(frame.bytes().len()).unwrap_or(u64::MAX);
        hasher.update(length.to_be_bytes());
        hasher.update(frame.bytes());
        frames += 1;
        wire_bytes = wire_bytes
            .checked_add(length)
            .ok_or_else(|| CliError::new(Kind::Internal, "plan wire bytes overflowed"))?;
    }
    reader.rewind().map_err(CliError::classified)?;
    let repeat = u64::from(arguments.repeat);
    Ok(crate::system::PlanSummary {
        digest: packetcraftr_core::field::hex::compact_hex(&hasher.finalize()),
        packets: frames.saturating_mul(repeat),
        wire_bytes: wire_bytes.saturating_mul(repeat),
        destination: None,
        policy_digest,
    })
}

impl From<routing::Error> for CliError {
    fn from(error: routing::Error) -> Self {
        let message = match &error {
            routing::Error::SourceSyntax => {
                "--map-interface requires SOURCE_ID=OUTPUT_INTERFACE".into()
            }
            routing::Error::FilterSyntax => "--map-filter requires EXPR=>OUTPUT_INTERFACE".into(),
            routing::Error::SourceId { .. } => {
                "source interface must be an unsigned capture-global ID".into()
            }
            routing::Error::TooMany { .. } => {
                format!(
                    "replay permits at most {} interface rules",
                    routing::MAX_RULES
                )
            }
            _ => return Self::classified(error),
        };
        Self::wrapping(Kind::Usage, message, &error)
    }
}

fn requested_interface<R>(request: &Request<R>) -> Option<route::Interface> {
    request.routing.fallback().cloned()
}

struct CaptureSettings {
    compression: crate::command_options::Compression,
    format: capture::Format,
}

fn drive<P, K, R>(
    client: &packetcraftr::Client<P, K>,
    request: Request<R>,
    sink: impl packetcraftr::Sink<Event, Ack = ()>,
) -> Result<packetcraftr::replay::Report, CliError>
where
    P: PacketProviders,
    K: Clock,
    R: Read,
{
    client.replay(request, sink).map_err(replay_error)
}

fn replay_error(error: packetcraftr::replay::Error) -> CliError {
    let broken_pipe = match &error {
        packetcraftr::replay::Error::Output { source, .. }
            if source.classification().code == crate::code::IoStdoutBrokenPipe =>
        {
            Some(source.classification())
        }
        _ => None,
    };
    let mut cli = CliError::classified(error);
    if let Some(classification) = broken_pipe {
        cli.classification = classification;
    }
    cli
}

fn replay_text<P: PacketProviders, K: Clock, R: Read>(
    invocation: &crate::invocation::Invocation,
    client: &packetcraftr::Client<P, K>,
    request: Request<R>,
    filtered: bool,
    presentation: crate::invocation::Presentation,
    truncation: Option<capture::TruncationNotice>,
) -> Result<(), CliError> {
    let worker_invocation = invocation.clone();
    let runtime = invocation.output_writer_runtime();
    let sink = packetcraftr::Isolated::new(&runtime, move |(event, _)| {
        let Event::Frame(evidence) = event;
        text_record_with(evidence, presentation, |frame, presentation| {
            rendering::write_frame_text(&worker_invocation, frame, presentation)
        })
    })
    .map_err(CliError::classified)?;
    let report = drive(client, request, sink)?;
    rendering::render_summary(invocation, &report, filtered)?;
    crate::input::emit_truncation_warning_stderr(truncation)
}

fn replay_aggregate<P: PacketProviders, K: Clock, R: Read>(
    invocation: &crate::invocation::Invocation,
    client: &packetcraftr::Client<P, K>,
    request: Request<R>,
    truncation: Option<capture::TruncationNotice>,
) -> Result<(), CliError> {
    let started = SystemClock.now();
    let requested_interface = requested_interface(&request);
    let link_mode = request.options.link_mode;
    let mut frames = Vec::new();
    let report = drive(
        client,
        request,
        packetcraftr::forwarding(|Event::Frame(evidence): Event, _| {
            let frame = output_frame(evidence)?;
            frames.push(frame);
            Ok(())
        }),
    )?;
    let stats = output::stats(&report, started.elapsed());
    let result = output::Report::try_from((report, requested_interface, link_mode, frames))
        .map_err(CliError::classified)?;
    let diagnostics = crate::input::truncation_diagnostics(truncation);
    emit_published(
        invocation,
        crate::output::contract::Command::Replay,
        Published::new(result, diagnostics).with_stats(stats),
    )
}

fn replay_stream<P: PacketProviders, K: Clock, R: Read>(
    invocation: &crate::invocation::Invocation,
    client: &packetcraftr::Client<P, K>,
    request: Request<R>,
    truncation: Option<capture::TruncationNotice>,
) -> Result<(), CliError> {
    let started = SystemClock.now();
    let stream = &invocation.output;
    let interface = requested_interface(&request);
    let link_mode = request.options.link_mode;
    let mut emitter = crate::commands::execution::emitter(invocation, |evidence, stream| {
        render_stream_record(stream, evidence).map_err(CliError::classified)
    })?;
    let emit = packetcraftr::forwarding(|Event::Frame(evidence): Event, control| match control {
        Some(control) => emitter.publish_controlled(evidence, control),
        None => emitter.publish(evidence),
    });
    let report = drive(client, request, emit)?;
    let stats = output::stats(&report, started.elapsed());
    let result = output::Report::try_from((report, interface, link_mode, Vec::new()))
        .map_err(CliError::classified)?;
    let diagnostics = crate::input::truncation_diagnostics(truncation);
    Ok(stream.complete_published(Published::new(result, diagnostics).with_stats(stats))?)
}

fn replay_capture<P: PacketProviders, K: Clock, R: Read>(
    invocation: &crate::invocation::Invocation,
    client: &packetcraftr::Client<P, K>,
    request: Request<R>,
    settings: CaptureSettings,
    truncation: Option<capture::TruncationNotice>,
) -> Result<(), CliError> {
    replay_capture_to(invocation, client, request, settings, io::stdout())?;
    crate::input::emit_truncation_warning_stderr(truncation)
}

struct Shared<T>(Arc<Mutex<Option<T>>>);

impl<T> Shared<T> {
    fn new(value: T) -> Self {
        Self(Arc::new(Mutex::new(Some(value))))
    }

    fn take(&self) -> Option<T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<W: Write> Write for Shared<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner) {
            Some(writer) => writer.write(bytes),
            None => Err(io::Error::other(
                "replay capture output is already finished",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner) {
            Some(writer) => writer.flush(),
            None => Ok(()),
        }
    }
}

fn replay_capture_to<P, K, R, W>(
    invocation: &crate::invocation::Invocation,
    client: &packetcraftr::Client<P, K>,
    request: Request<R>,
    settings: CaptureSettings,
    destination: W,
) -> Result<(), CliError>
where
    P: PacketProviders,
    K: Clock,
    R: Read,
    W: Write + Send + 'static,
{
    // Rejected before the destination is wrapped, so no compressed container is written.
    if settings.format == capture::Format::Pcap
        && request.source.reader().format() != capture::Format::Pcap
    {
        return Err(CliError::classified(
            capture::Error::MetadataNotRepresentable {
                format: settings.format,
                field: "pcapng replay evidence",
            },
        ));
    }
    let destination = Shared::new(settings.compression.writer(destination)?);
    let result = (|| {
        let writer = Shared::new(capture_writer(
            request.source.reader(),
            destination.clone(),
            settings.format,
            request.options.limits,
        )?);
        let records = writer.clone();
        let runtime = invocation.output_writer_runtime();
        let sink = packetcraftr::Isolated::new(&runtime, move |(event, _)| {
            let Event::Frame(evidence) = event;
            match &mut *records.0.lock().unwrap_or_else(PoisonError::into_inner) {
                Some(writer) => render_capture_record(writer, evidence),
                None => Err(output_failure(
                    "replay capture output is already finished",
                    io::Error::other("capture writer closed"),
                )),
            }
        })
        .map_err(CliError::classified)?;
        let replayed = drive(client, request, sink);
        let mut writer = writer.take();
        replayed?;
        writer
            .as_mut()
            .map_or(Ok(()), SourceCaptureWriter::flush)
            .map_err(|source| stream_capture_error("flush capture output failed", source))
    })();
    let destination: compression::Output<W> = destination
        .take()
        .expect("only the command finishes the capture output");
    finish_compressed_output(result, destination)
}

fn output_failure(
    message: &'static str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> BoundaryError {
    let classification = CliError::new(Kind::Io, message).classification;
    BoundaryError::with_source(message, classification, source_causes(&source), source)
}

fn output_frame(evidence: FrameEvidence) -> Result<output::Frame, BoundaryError> {
    output::Frame::try_from(evidence)
        .map_err(|source| output_failure("replay frame output failed", source))
}

fn text_record_with(
    evidence: FrameEvidence,
    presentation: crate::invocation::Presentation,
    write_record: impl FnOnce(&output::Frame, crate::invocation::Presentation) -> Result<(), WriteError>,
) -> Result<(), BoundaryError> {
    let result = output_frame(evidence)?;
    write_record(&result, presentation).map_err(|source| match source {
        WriteError::Interrupted(interrupted) => BoundaryError::from_error(interrupted),
        WriteError::Write(source) => {
            CliError::text_stdout("write stdout failed", &source).into_boundary_error()
        }
    })
}

fn render_stream_record(
    stream: &StreamEncoder,
    evidence: FrameEvidence,
) -> Result<(), BoundaryError> {
    let result = output_frame(evidence)?;
    stream
        .emit_published(Published::new(result, Vec::new()))
        .map_err(|error| match error {
            EncodeError::Cancelled(cancelled) => BoundaryError::from_error(cancelled),
            EncodeError::Deadline { source, .. } => BoundaryError::from_error(source),
            error => output_failure("write replay record failed", error),
        })
}

fn capture_writer<R: Read, W: Write>(
    reader: &Reader<R>,
    destination: W,
    format: capture::Format,
    limits: packetcraftr::replay::Limits,
) -> Result<SourceCaptureWriter<W>, CliError> {
    let writer = match format {
        capture::Format::Pcap => classic_writer(reader, destination, limits)?,
        capture::Format::PcapNg => Writer::pcapng_with_options(
            destination,
            capture::PcapNgOptions {
                endianness: reader.endianness(),
                max_size: limits.max_frame_bytes,
                // --max-interfaces bounds each input section, not the one output section.
                max_interfaces: capture::DEFAULT_MAX_TOTAL_INTERFACES,
                stream_limits: stream_limits(limits),
            },
        )
        .map_err(|source| stream_capture_error("initialize capture output failed", source))?,
    };
    Ok(SourceCaptureWriter::new(writer))
}

fn classic_writer<R: Read, W: Write>(
    reader: &Reader<R>,
    destination: W,
    limits: packetcraftr::replay::Limits,
) -> Result<Writer<W>, CliError> {
    let interface = reader.interfaces()[0].clone();
    let snap_length = usize::try_from(interface.snap_len).map_err(|_| {
        CliError::new(
            Kind::Usage,
            "capture snap length exceeds the platform size limit",
        )
    })?;
    Writer::pcap_with_options(
        destination,
        interface.link_type,
        capture::PcapOptions {
            endianness: reader.endianness(),
            timestamp_resolution: interface.timestamp_resolution,
            snap_len: snap_length,
            max_size: limits.max_frame_bytes,
            stream_limits: stream_limits(limits),
        },
    )
    .map_err(|source| stream_capture_error("initialize capture output failed", source))
}

const fn stream_limits(limits: packetcraftr::replay::Limits) -> Limits {
    Limits {
        max_frames: limits.max_source_frames,
        max_bytes: limits.max_transmitted_bytes,
    }
}

fn render_capture_record<W: Write>(
    writer: &mut SourceCaptureWriter<W>,
    evidence: FrameEvidence,
) -> Result<(), BoundaryError> {
    writer
        .write_source_frame(
            evidence.frame.interface,
            evidence.capture_interface,
            evidence.frame,
        )
        .map_err(|source| output_failure("write capture output failed", source))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_error_preserves_text_broken_pipe_classification() {
        let broken_pipe = io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe");
        let text_broken = replay_error(packetcraftr::replay::Error::Output {
            source_index: 0,
            source: CliError::text_stdout("write stdout failed", &broken_pipe)
                .into_boundary_error(),
        });
        assert!(text_broken.is_broken_pipe());

        let other_io = io::Error::other("disk full");
        let text_other = replay_error(packetcraftr::replay::Error::Output {
            source_index: 0,
            source: CliError::text_stdout("write stdout failed", &other_io).into_boundary_error(),
        });
        assert!(!text_other.is_broken_pipe());
        assert_eq!(text_other.classification.code.as_str(), "io.replay");

        let stream_broken = replay_error(packetcraftr::replay::Error::Output {
            source_index: 0,
            source: output_failure("write replay record failed", broken_pipe),
        });
        assert!(!stream_broken.is_broken_pipe());
        assert_eq!(stream_broken.classification.code.as_str(), "io.replay");
    }
}
