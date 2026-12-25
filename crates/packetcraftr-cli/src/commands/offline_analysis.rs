// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod event_output;
pub(in crate::commands) mod output;
mod rendering;

pub(super) use self::event_output::EventOutput;
pub(super) use self::rendering::{
    encapsulation_text, ip_event_sink, render_clock, render_headers_and_trailers, render_scope,
    render_tcp_stream_issue,
};
use crate::command_options::Bounded as _;
use crate::output::envelope::Published;
use std::sync::Arc;
use std::time::Duration;

use packetcraftr_core::analysis;
use packetcraftr_core::capture_file::{Reader, TruncationNotice};
use packetcraftr_core::diagnostic::Diagnostic as RuntimeDiagnostic;
use packetcraftr_core::filter::Filter;
use packetcraftr_core::registry::Registry;

use std::io::Read;
use std::path::Path;

use analysis::{StreamRef, StreamTransport};
use packetcraftr_core::error::Kind;

use crate::command_options::{DecodeArgs, OfflineLimitsArgs, Selector};
use crate::errors::CliError;
use crate::filtering::{self, Capabilities};
use crate::output::contract::{Command, Format};
use crate::publication::emit_published;

pub(super) struct AnalysisSetup {
    pub(super) capture_limits: crate::command_options::OfflineCaptureLimits,
    pub(super) registry: Arc<Registry>,
    pub(super) filter: Option<Filter>,
    pub(super) time_bounds: Option<packetcraftr_core::frame::TimeBounds>,
    pub(super) ip_overlap: analysis::reassembly::ip::OverlapPolicy,
    pub(super) limits: analysis::Limits,
}

impl AnalysisSetup {
    pub(super) fn open(
        &self,
        invocation: &crate::invocation::Invocation,
        path: &Path,
    ) -> Result<Reader<Box<dyn Read>>, CliError> {
        crate::input::open_capture(
            &invocation.control,
            &invocation.output,
            path,
            self.capture_limits,
        )
    }

    pub(super) fn session<C: analysis::Collector>(
        &self,
        invocation: &crate::invocation::Invocation,
        collector: C,
        stream: Option<StreamRef>,
    ) -> analysis::Session<'_, C> {
        self.session_with_tls(invocation, collector, stream, None, false)
    }

    pub(super) fn session_with_tls<C: analysis::Collector>(
        &self,
        invocation: &crate::invocation::Invocation,
        collector: C,
        stream: Option<StreamRef>,
        keylog: Option<analysis::keylog::KeyLog>,
        decrypt_tls: bool,
    ) -> analysis::Session<'_, C> {
        analysis::Session::new(
            self.registry.clone(),
            analysis::SessionOptions {
                stream,
                keylog,
                decrypt_tls,
                ..self.session_options(invocation)
            },
            collector,
        )
    }

    pub(super) fn options(
        &self,
        invocation: &crate::invocation::Invocation,
    ) -> analysis::Options<'_> {
        self.session_options(invocation).into()
    }

    fn session_options(
        &self,
        invocation: &crate::invocation::Invocation,
    ) -> analysis::SessionOptions<'_> {
        analysis::SessionOptions {
            deadline: invocation.control.deadline.clone(),
            cancellation: Some(invocation.control.cancellation.clone()),
            filter: self.filter.as_ref(),
            stream: None,
            time_bounds: self.time_bounds,
            ip_overlap: self.ip_overlap,
            keylog: None,
            decrypt_tls: false,
            limits: self.limits.clone(),
        }
    }
}

pub(super) fn read_keylog_bytes(
    invocation: &crate::invocation::Invocation,
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, CliError> {
    let mut file = crate::input::open_regular_file(&invocation.control, path, "TLS key log")?;
    let deadline = invocation.control.io_control();
    let mut output = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        deadline.enforce().map_err(CliError::classified)?;
        let read = file
            .read(&mut buffer)
            .map_err(|error| CliError::caused(Kind::Io, &error))?;
        if read == 0 {
            break;
        }
        if output.len().saturating_add(read) > max_bytes {
            return Err(CliError::new(
                Kind::Policy,
                format!("TLS key log input exceeded {max_bytes} bytes"),
            ));
        }
        output.extend_from_slice(&buffer[..read]);
    }
    Ok(output)
}

pub(super) fn load_keylog(
    invocation: &crate::invocation::Invocation,
    path: Option<&Path>,
) -> Result<Option<analysis::keylog::KeyLog>, CliError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let mut file = crate::input::open_regular_file(&invocation.control, path, "TLS key log")?;
    let deadline = invocation.control.io_control();
    let mut keylog = analysis::keylog::KeyLog::new();
    let mut buffer = [0_u8; 8192];
    let mut total_read = 0_u64;
    loop {
        deadline.enforce().map_err(CliError::classified)?;
        let read = file
            .read(&mut buffer)
            .map_err(|error| CliError::caused(Kind::Io, &error))?;
        if read == 0 {
            keylog.append(&[], true);
            break;
        }
        total_read = total_read.saturating_add(read as u64);
        if total_read > 64 * 1024 * 1024 {
            return Err(CliError::new(
                Kind::Policy,
                "TLS key log input exceeded 64 MiB",
            ));
        }
        keylog.append(&buffer[..read], false);
    }
    Ok(Some(keylog))
}

pub(super) fn prepare(
    limits: OfflineLimitsArgs,
    filter_source: Option<&str>,
    decode: &DecodeArgs,
) -> Result<AnalysisSetup, CliError> {
    let capture_limits = limits.capture.limits()?;
    let duration = limits.duration;
    let ip_overlap = limits.ip_overlap.into();
    let time_bounds = limits.epoch.resolve()?;
    let registry = decode.registry()?;
    let filter = filter_source
        .map(|source| filtering::compile(source, &registry, Capabilities::stream_capable()))
        .transpose()?;
    let limits = analysis::Limits {
        max_provenance_bytes: limits.max_provenance_bytes,
        max_frames: capture_limits.max_frames(),
        max_bytes: capture_limits.max_bytes(),
        max_frame_bytes: capture_limits.reader_bounds().max_frame_bytes,
        max_flows: limits.max_flows,
        max_scope_bytes: limits.max_scope_bytes,
        // Each conversation occupies one TCP reassembly flow per direction.
        tcp: analysis::reassembly::tcp::Limits {
            max_flows: limits.max_flows.saturating_mul(2),
            max_bytes_per_flow: limits.max_tcp_bytes_per_flow,
            max_aggregate_bytes: limits.max_tcp_reassembly_bytes,
            max_segments_per_flow: limits.max_tcp_segments_per_flow,
            idle_expiry: Duration::from_millis(limits.tcp_idle_expiry_ms),
        },
        ip: analysis::reassembly::ip::Limits {
            max_datagrams: limits.max_ip_datagrams,
            max_fragments_per_datagram: limits.max_ip_fragments_per_datagram,
            max_bytes_per_datagram: limits.max_ip_bytes_per_datagram,
            max_aggregate_bytes: limits.max_ip_reassembly_bytes,
            max_retained_outcomes: limits.max_ip_outcomes,
            idle_expiry: Duration::from_millis(limits.ip_idle_expiry_ms),
        },
        max_duration: duration.max_duration(),
    };
    limits.validate().map_err(CliError::classified)?;

    Ok(AnalysisSetup {
        capture_limits,
        registry,
        filter,
        time_bounds,
        ip_overlap,
        limits,
    })
}

pub(super) struct Inspection<'a> {
    pub(super) path: &'a Path,
    pub(super) limits: OfflineLimitsArgs,
    pub(super) decode: &'a DecodeArgs,
    pub(super) application: crate::command_options::ApplicationLimits,
    pub(super) selector: Option<StreamRef>,
    pub(super) filter: Option<&'a str>,
    pub(super) keylog: Option<&'a Path>,
    pub(super) decrypt_tls: bool,
}

pub(super) fn inspect<C: analysis::Collector>(
    invocation: &crate::invocation::Invocation,
    inspection: Inspection<'_>,
    collector: C,
    publish: impl FnMut(&mut EventOutput<'_>, C::Event) -> Result<(), CliError>,
) -> Result<(analysis::Outcome<C>, Option<TruncationNotice>), CliError> {
    let budget = std::rc::Rc::new(std::cell::Cell::new(
        inspection.application.max_output_bytes(),
    ));
    inspect_with_budget(invocation, inspection, budget, collector, publish)
}

pub(super) fn inspect_with_budget<C: analysis::Collector>(
    invocation: &crate::invocation::Invocation,
    inspection: Inspection<'_>,
    budget: std::rc::Rc<std::cell::Cell<usize>>,
    collector: C,
    mut publish: impl FnMut(&mut EventOutput<'_>, C::Event) -> Result<(), CliError>,
) -> Result<(analysis::Outcome<C>, Option<TruncationNotice>), CliError> {
    let Inspection {
        path,
        limits,
        decode,
        selector,
        filter,
        keylog,
        decrypt_tls,
        ..
    } = inspection;
    let loaded_keylog = load_keylog(invocation, keylog)?;
    let setup = prepare(limits, filter, decode)?;
    let session =
        setup.session_with_tls(invocation, collector, selector, loaded_keylog, decrypt_tls);
    let mut reader = setup.open(invocation, path)?;
    let mut output = EventOutput::with_budget(invocation, budget);
    let outcome = session
        .run(
            &mut reader,
            ip_event_sink(invocation.format, &invocation.output),
            |event| publish(&mut output, event).map_err(CliError::into_boundary_error),
        )
        .map_err(CliError::classified)?;
    let truncation = reader.truncation_notice();
    if outcome.selected_absent() && truncation.is_none() {
        return Err(CliError::stream_not_present(
            "selected stream is not present",
        ));
    }
    Ok((outcome, truncation))
}

pub(super) fn require_tcp_stream(
    stream: Option<&Selector<StreamRef>>,
    protocol: &str,
) -> Result<Option<StreamRef>, CliError> {
    let selector = stream.map(Selector::get).transpose()?;
    if selector.is_some_and(|selected| selected.transport != StreamTransport::Tcp) {
        return Err(CliError::new(
            Kind::Usage,
            format!("{protocol} inspection requires --stream tcp:INDEX"),
        ));
    }
    Ok(selector)
}

pub(super) fn complete_application<C, R>(
    invocation: &crate::invocation::Invocation,
    command: Command,
    complete: C,
    diagnostics: Vec<RuntimeDiagnostic>,
    report: impl FnOnce(C) -> R,
    render: impl FnOnce(&crate::invocation::Invocation, &C) -> Result<(), CliError>,
) -> Result<(), CliError>
where
    C: serde::Serialize,
    R: serde::Serialize,
{
    match invocation.format {
        Format::Json => emit_published(
            invocation,
            command,
            Published::new(report(complete), diagnostics),
        ),
        Format::Ndjson => invocation
            .output
            .complete_published(Published::new(complete, diagnostics))
            .map_err(Into::into),
        Format::Text => {
            render(invocation, &complete)?;
            crate::terminal::render_diagnostics_stderr(&diagnostics)
        }
        other => other.unreachable(),
    }
}
