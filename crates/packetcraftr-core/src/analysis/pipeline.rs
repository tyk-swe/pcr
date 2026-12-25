// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! The bounded read → dissect → IP reassemble → index → filter → TCP dispatch
//! loop shared by the offline analysis commands.

use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use crate::budget::Deadline;
use crate::capture_file::Reader;
use crate::decode::{DecodedPacket, Dissector};
use crate::filter::Filter;
use crate::registry::Registry;

use crate::analysis::adapter::{
    ScopeBase, TcpTransport, UdpTransport, ip_fragments, replayed_ip_prefix_layers, tcp_segment,
    transports, udp_flow,
};
use crate::analysis::conversation_index::StreamIndex;
use crate::analysis::reassembly::ip::{CompletedDatagram, DatagramKey};
use crate::analysis::scope::{Interner, Limits as ScopeLimits, MAX_SCOPES};
use crate::analysis::{Error, StreamTransport};
use crate::frame::{Frame, LinkType};

mod clock;
mod dispatch;
mod ip;
mod limits;
mod options;
mod record;

pub use clock::ClockReport;
pub use ip::{
    IpCounters, IpDatagramOutcome, IpEvent, IpEventRecord, IpFamilyCounters, IpReassemblyReport,
};
pub use limits::Limits;
pub use options::{Options, Plan};
pub use record::{Conversation, DerivedDatagram, FrameRecord, TcpEventRecord, TcpView, UdpView};

use clock::CaptureClock;
use dispatch::ReassemblyDispatch;
use ip::IpDispatch;

#[derive(Clone, Default)]
pub struct Summary {
    pub incomplete_sources: Vec<crate::analysis::provenance::IncompleteSources>,
    pub source_outcomes_omitted: u64,
    pub clock: ClockReport,
    pub frames_read: u64,
    pub bytes_read: u64,
    pub frames_matched: u64,
    pub truncated_frames: u64,
    pub capture_truncation: Option<crate::capture_file::TruncationNotice>,
    pub trailing_tcp_events: Vec<TcpEventRecord>,
    pub trailing_tls_secrets: Vec<bytes::Bytes>,
    pub ip_reassembly: IpReassemblyReport,
    pub interfaces: Vec<crate::capture_file::Interface>,
    pub scopes: Vec<crate::analysis::scope::Definition>,
}

impl fmt::Debug for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Summary")
            .field("incomplete_sources", &self.incomplete_sources)
            .field("source_outcomes_omitted", &self.source_outcomes_omitted)
            .field("clock", &self.clock)
            .field("frames_read", &self.frames_read)
            .field("bytes_read", &self.bytes_read)
            .field("frames_matched", &self.frames_matched)
            .field("truncated_frames", &self.truncated_frames)
            .field("capture_truncation", &self.capture_truncation)
            .field("trailing_tcp_events", &self.trailing_tcp_events)
            .field(
                "trailing_tls_secrets",
                &format_args!("[redacted; {} block(s)]", self.trailing_tls_secrets.len()),
            )
            .field("ip_reassembly", &self.ip_reassembly)
            .field("interfaces", &self.interfaces)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl Summary {
    pub fn input_incomplete(&self) -> bool {
        self.truncated_frames > 0
            || self.capture_truncation.is_some()
            || self.ip_reassembly.counters.ipv4.incomplete_datagrams > 0
            || self.ip_reassembly.counters.ipv6.incomplete_datagrams > 0
            || !self.incomplete_sources.is_empty()
            || self.source_outcomes_omitted > 0
    }
}

/// Reassembly idle expiry follows capture timestamps, independent of wall-clock
/// time.
pub fn run<R, F>(
    reader: &mut Reader<R>,
    registry: Arc<Registry>,
    options: &Options<'_>,
    sink: F,
) -> Result<Summary, Error>
where
    R: Read,
    F: FnMut(FrameRecord<'_>) -> Result<(), crate::error::BoundaryError>,
{
    run_with_ip_events(reader, registry, options, |_| Ok(()), sink)
}

/// [`run`], additionally delivering capture-global IP lifecycle events before
/// any downstream record enabled by the same physical frame.
pub fn run_with_ip_events<R, I, F>(
    reader: &mut Reader<R>,
    registry: Arc<Registry>,
    options: &Options<'_>,
    ip_sink: I,
    mut sink: F,
) -> Result<Summary, Error>
where
    R: Read,
    I: FnMut(IpEventRecord) -> Result<(), crate::error::BoundaryError>,
    F: FnMut(FrameRecord<'_>) -> Result<(), crate::error::BoundaryError>,
{
    run_controlled(reader, registry, options, ip_sink, |record, _| sink(record))
        .map(|(summary, _)| summary)
}

pub(super) fn run_controlled<R, I, F>(
    reader: &mut Reader<R>,
    registry: Arc<Registry>,
    options: &Options<'_>,
    ip_sink: I,
    sink: F,
) -> Result<(Summary, Arc<Deadline>), Error>
where
    R: Read,
    I: FnMut(IpEventRecord) -> Result<(), crate::error::BoundaryError>,
    F: FnMut(FrameRecord<'_>, &Deadline) -> Result<(), crate::error::BoundaryError>,
{
    run_with_timestamp(
        reader,
        registry,
        options,
        ip_sink,
        sink,
        require_timestamp,
        |reader, on_secret| {
            reader.next_frame_observing_secrets(|ty, payload| {
                on_secret(ty, payload);
                Ok(())
            })
        },
    )
}

/// Analyzes physical observations without requiring capture timestamps.
pub fn run_observations<R, F>(
    reader: &mut Reader<R>,
    registry: Arc<Registry>,
    options: &Options<'_>,
    mut sink: F,
) -> Result<Summary, Error>
where
    R: Read,
    F: FnMut(FrameRecord<'_, Option<SystemTime>>) -> Result<(), crate::error::BoundaryError>,
{
    run_with_timestamp(
        reader,
        registry,
        options,
        |_| Ok(()),
        |record, _| sink(record),
        |timestamp, _| Ok(timestamp),
        |reader, on_secret| {
            reader.next_frame_observing_secrets(|ty, payload| {
                on_secret(ty, payload);
                Ok(())
            })
        },
    )
    .map(|(summary, _)| summary)
}

fn require_timestamp(timestamp: Option<SystemTime>, number: u64) -> Result<SystemTime, Error> {
    timestamp.ok_or(Error::TimestampUnavailable { number })
}

pub(super) fn run_with_frames<R, F>(
    reader: &mut Reader<R>,
    registry: Arc<Registry>,
    options: &Options<'_>,
    mut sink: F,
    mut next_frame: impl FnMut(&mut Reader<R>) -> Result<Option<Frame>, crate::capture_file::Error>,
) -> Result<Summary, Error>
where
    R: Read,
    F: FnMut(FrameRecord<'_>) -> Result<(), crate::error::BoundaryError>,
{
    run_with_timestamp(
        reader,
        registry,
        options,
        |_| Ok(()),
        |record, _| sink(record),
        require_timestamp,
        |reader, _| next_frame(reader),
    )
    .map(|(summary, _)| summary)
}

fn run_with_timestamp<R, I, F, T>(
    reader: &mut Reader<R>,
    registry: Arc<Registry>,
    options: &Options<'_>,
    mut ip_sink: I,
    mut sink: F,
    record_timestamp: impl Fn(Option<SystemTime>, u64) -> Result<T, Error>,
    mut next_frame: impl FnMut(
        &mut Reader<R>,
        &mut dyn FnMut(u32, &[u8]),
    ) -> Result<Option<Frame>, crate::capture_file::Error>,
) -> Result<(Summary, Arc<Deadline>), Error>
where
    R: Read,
    I: FnMut(IpEventRecord) -> Result<(), crate::error::BoundaryError>,
    F: FnMut(FrameRecord<'_, T>, &Deadline) -> Result<(), crate::error::BoundaryError>,
{
    options.limits.validate()?;
    let previous = reader.deadline();
    // Reader cancellation can be configured separately from its deadline. It
    // remains part of the run after reading finishes, including Pass::finish.
    let reader_cancellation = reader
        .cancellation()
        .map(|signal| Arc::new(Deadline::new(Duration::MAX).with_cancellation(Some(signal))));
    let deadline = Arc::new(
        Deadline::new(options.limits.max_duration)
            .with_cancellation(options.cancellation.clone())
            .with_parent(options.deadline.clone())
            .with_parent(previous.clone())
            .with_parent(reader_cancellation),
    );
    // `next_frame` may consume arbitrarily many metadata records. Give those
    // record boundaries the same phase and invocation clocks as packet work.
    reader.replace_deadline(Some(deadline.clone()));
    let scope = ReaderDeadlineScope { reader, previous };
    let mut processor = FramePipeline::start(registry, options.clone(), deadline.clone())?;
    loop {
        enforce_deadline(&deadline)?;
        let number = processor.input.frames().saturating_add(1);
        let mut frame_secrets = Vec::new();
        let Some(frame) = next_frame(scope.reader, &mut |secrets_type, payload| {
            if secrets_type == crate::capture_file::PCAPNG_SECRETS_TYPE_TLS_KEY_LOG
                && !payload.is_empty()
            {
                frame_secrets.push(bytes::Bytes::copy_from_slice(payload));
            }
        })
        .map_err(|source| Error::Capture { number, source })?
        else {
            for secrets in frame_secrets {
                processor.append_tls_secrets(secrets);
            }
            break;
        };
        for secrets in frame_secrets {
            processor.append_tls_secrets(secrets);
        }
        processor.push_with_timestamp(
            number,
            frame,
            &mut ip_sink,
            &mut |record: FrameRecord<'_, T>| sink(record, &deadline),
            &record_timestamp,
        )?;
    }
    let mut summary = processor.finish(scope.reader.interfaces().to_vec(), ip_sink)?;
    summary.capture_truncation = scope.reader.truncation_notice();
    enforce_deadline(&deadline)?;
    Ok((summary, deadline))
}

struct ReaderDeadlineScope<'a, R: Read> {
    reader: &'a mut Reader<R>,
    previous: Option<Arc<Deadline>>,
}

impl<R: Read> Drop for ReaderDeadlineScope<'_, R> {
    fn drop(&mut self) {
        self.reader.replace_deadline(self.previous.take());
    }
}

/// Incremental packet analysis with the same reconstruction and selection as capture-file runs.
pub struct FramePipeline {
    options: Options<'static>,
    filter: Option<Filter>,
    stages: options::ResolvedStages,
    deadline: Arc<Deadline>,
    decoder: Dissector,
    tcp_streams: StreamIndex,
    udp_streams: StreamIndex,
    scopes: Interner,
    clock: CaptureClock,
    reassembly_dispatch: ReassemblyDispatch,
    ip_dispatch: IpDispatch,
    provenance: Option<crate::analysis::provenance::Tracker>,
    keylog: crate::analysis::keylog::KeyLog,
    tls_decryptor: Option<crate::analysis::tls_decrypt::TcpTlsDecryptor>,
    pending_tls_secrets: Vec<bytes::Bytes>,
    tls_secrets_budget: usize,
    input: crate::capture_file::Budget,
    frames_matched: u64,
    truncated_frames: u64,
}

impl FramePipeline {
    pub fn new(registry: Arc<Registry>, options: Options<'_>) -> Result<Self, Error> {
        let deadline = Arc::new(
            Deadline::new(options.limits.max_duration)
                .with_cancellation(options.cancellation.clone())
                .with_parent(options.deadline.clone()),
        );
        Self::start(registry, options, deadline)
    }

    fn start(
        registry: Arc<Registry>,
        options: Options<'_>,
        deadline: Arc<Deadline>,
    ) -> Result<Self, Error> {
        options.limits.validate()?;
        let stages = options.stages();
        let filter = options.filter.cloned();
        let options = Options {
            filter: None,
            ..options
        };
        let limits = &options.limits;
        let max_scopes = usize::try_from(limits.max_frames)
            .unwrap_or(usize::MAX)
            .saturating_mul(3)
            .min(MAX_SCOPES);
        let scopes = Interner::with_limits(ScopeLimits {
            max_scopes,
            max_bytes: limits.max_scope_bytes,
        })
        .map_err(|source| Error::Scope { number: 0, source })?;
        let reassembly_dispatch = ReassemblyDispatch::new(options.tcp_events, limits)?;
        let ip_dispatch = IpDispatch::new(limits.ip.clone(), options.ip_overlap)?;
        let provenance = options
            .track_sources
            .then(|| {
                crate::analysis::provenance::Tracker::new(
                    limits.max_provenance_bytes,
                    limits.ip.max_retained_outcomes,
                )
            })
            .transpose()?;
        let input = limits.capture_budget()?;
        let keylog = options.keylog.clone().unwrap_or_default();
        let tls_decryptor = (options.decrypt_tls && options.tcp_events).then(|| {
            crate::analysis::tls_decrypt::TcpTlsDecryptor::with_budget(
                limits.max_flows,
                limits.tcp.max_aggregate_bytes,
            )
        });
        Ok(Self {
            options,
            filter,
            stages,
            deadline,
            decoder: Dissector::new(registry),
            tcp_streams: StreamIndex::default(),
            udp_streams: StreamIndex::default(),
            scopes,
            clock: CaptureClock::new(),
            reassembly_dispatch,
            ip_dispatch,
            provenance,
            keylog,
            tls_decryptor,
            pending_tls_secrets: Vec::new(),
            tls_secrets_budget: crate::analysis::keylog::DEFAULT_KEYLOG_LIMIT_BYTES,
            input,
            frames_matched: 0,
            truncated_frames: 0,
        })
    }

    pub(crate) fn append_tls_secrets(&mut self, bytes: bytes::Bytes) {
        const TLS_SECRET_ENTRY_OVERHEAD: usize = 64;
        if bytes.is_empty() {
            return;
        }
        if self.options.decrypt_tls {
            self.keylog.append(&bytes, true);
        }
        let charge = bytes.len().saturating_add(TLS_SECRET_ENTRY_OVERHEAD);
        if charge <= self.tls_secrets_budget {
            self.tls_secrets_budget -= charge;
            self.pending_tls_secrets.push(bytes);
        }
    }

    /// Processes a frame at its one-based source position before filtering.
    pub fn push<I, F>(
        &mut self,
        number: u64,
        frame: Frame,
        ip_sink: I,
        sink: F,
    ) -> Result<(), Error>
    where
        I: FnMut(IpEventRecord) -> Result<(), crate::error::BoundaryError>,
        F: FnMut(FrameRecord<'_>) -> Result<(), crate::error::BoundaryError>,
    {
        self.push_with_timestamp(number, frame, ip_sink, sink, require_timestamp)
    }

    fn push_with_timestamp<I, F, T>(
        &mut self,
        number: u64,
        frame: Frame,
        mut ip_sink: I,
        mut sink: F,
        record_timestamp: impl FnOnce(Option<SystemTime>, u64) -> Result<T, Error>,
    ) -> Result<(), Error>
    where
        I: FnMut(IpEventRecord) -> Result<(), crate::error::BoundaryError>,
        F: FnMut(FrameRecord<'_, T>) -> Result<(), crate::error::BoundaryError>,
    {
        let Self {
            options,
            filter,
            stages,
            deadline,
            decoder,
            tcp_streams,
            udp_streams,
            scopes,
            clock,
            reassembly_dispatch,
            ip_dispatch,
            provenance,
            keylog,
            tls_decryptor,
            pending_tls_secrets,
            tls_secrets_budget: _,
            input,
            frames_matched,
            truncated_frames,
        } = self;
        enforce_deadline(deadline)?;
        input
            .charge(frame.captured_length())
            .map_err(|source| Error::Capture { number, source })?;
        *truncated_frames = truncated_frames.saturating_add(u64::from(frame.is_truncated()));
        let limits = &options.limits;
        let stages = *stages;
        let stage = FrameStage { decoder, deadline };
        let timestamp = frame.timestamp;
        let record_timestamp = match record_timestamp(timestamp, number) {
            Err(Error::TimestampUnavailable { .. }) if options.time_bounds.is_some() => {
                return Ok(());
            }
            result => result?,
        };
        let decoded = decoder
            .decode(
                frame,
                crate::decode::Options {
                    limits: crate::packet::Limits {
                        max_packet_size: limits.max_frame_bytes,
                        ..crate::packet::Limits::default()
                    },
                },
            )
            .map_err(|source| Error::Decode { number, source })?;

        let physical_sources = provenance
            .as_ref()
            .zip(timestamp)
            .map(|(tracker, timestamp)| {
                tracker.single(crate::analysis::provenance::SourceFrame { number, timestamp })
            })
            .transpose()?;
        // Advance capture time before transport indexing and filtering.
        let clock_regression = timestamp.and_then(|timestamp| clock.observe(timestamp, number));
        let derived = if let Some(timestamp) = timestamp
            && stages.ip_reassembly
        {
            let now = clock.at(timestamp, number)?;
            advance_ip_reassembly(
                ip_dispatch,
                &stage,
                scopes,
                PhysicalFrame {
                    decoded: &decoded,
                    number,
                    now,
                },
                &mut ip_sink,
                provenance,
                physical_sources.as_ref(),
            )?
        } else {
            Vec::new()
        };
        let TransportViews { tcp, udp } = elect_transport_views(&decoded, &derived);
        let mut tcp_view = tcp.as_ref().map(|elected| TcpView {
            decoded: elected.decoded,
            layer: elected.transport.index,
            header: elected.transport.header,
            conversation: None,
            generation: None,
            pending_source_spans: 0,
            payload: &[],
        });
        let mut udp_view = udp.as_ref().map(|elected| UdpView {
            decoded: elected.decoded,
            layer: elected.transport.index,
            conversation: None,
        });

        // Assign stream IDs before filtering to keep them stable across runs.
        let mut segment = match tcp.as_ref().filter(|_| stages.tcp_index) {
            Some(elected) => tcp_segment(
                elected.decoded,
                elected.transport.clone(),
                elected.base,
                scopes,
            )
            .map_err(|source| Error::Scope { number, source })?,
            None => None,
        };
        if let (Some(elected), Some(segment)) = (tcp.as_ref(), segment.as_mut()) {
            segment.sources = if std::ptr::eq(elected.decoded, &decoded) {
                physical_sources.clone()
            } else {
                derived
                    .iter()
                    .find(|datagram| std::ptr::eq(&datagram.decoded, elected.decoded))
                    .and_then(|datagram| datagram.sources.clone())
            };
        }
        if let (Some(view), Some(segment)) = (&mut tcp_view, &segment) {
            let index = tcp_streams.assign(&segment.flow, number, limits.max_flows)?;
            view.conversation = Some(Conversation {
                index,
                flow: &segment.flow,
            });
            view.payload = &segment.payload;
        }
        let udp_flow = match udp.filter(|_| stages.udp_index) {
            Some(elected) => udp_flow(
                elected.decoded,
                elected.transport.clone(),
                elected.base,
                scopes,
            )
            .map_err(|source| Error::Scope { number, source })?,
            None => None,
        };
        if let (Some(view), Some(flow)) = (&mut udp_view, &udp_flow) {
            view.conversation = Some(Conversation {
                index: udp_streams.assign(flow, number, limits.max_flows)?,
                flow,
            });
        }
        let mut record = FrameRecord {
            number,
            timestamp: record_timestamp,
            decoded: &decoded,
            derived_datagrams: &derived,
            scopes,
            physical_sources: physical_sources.as_ref(),
            tcp: tcp_view,
            udp: udp_view,
            tcp_events: &[],
            tls_secrets: &[],
            clock_regression,
        };
        if let Some(bounds) = options.time_bounds
            && !bounds.contains(timestamp)
        {
            return Ok(());
        }
        if let Some(selected) = options.stream {
            let conversation = match selected.transport {
                StreamTransport::Tcp => record.tcp.and_then(|view| view.conversation),
                StreamTransport::Udp => record.udp.and_then(|view| view.conversation),
            };
            if conversation.is_none_or(|stream| stream.index != selected.index) {
                return Ok(());
            }
        }
        if let Some(filter) = filter.as_ref()
            && !record
                .matches(filter)
                .map_err(|source| Error::Filter { number, source })?
        {
            return Ok(());
        }
        *frames_matched = frames_matched.saturating_add(1);

        let mut tcp_events = if let Some(timestamp) = timestamp {
            reassembly_dispatch.dispatch(
                record.tcp.map(|view| view.header),
                segment.as_ref(),
                record
                    .tcp
                    .and_then(|view| view.conversation.map(|conversation| conversation.index)),
                timestamp,
                number,
            )?
        } else {
            Vec::new()
        };
        if let Some(decryptor) = tls_decryptor.as_mut() {
            tcp_events = decryptor.transform(tcp_events, number, keylog)?;
        }
        let frame_tls_secrets = std::mem::take(pending_tls_secrets);

        enforce_deadline(deadline)?;
        record.tcp_events = &tcp_events;
        record.tls_secrets = &frame_tls_secrets;
        if let (Some(view), Some(segment)) = (&mut record.tcp, segment.as_ref()) {
            view.generation = reassembly_dispatch.generation(&segment.flow);
            view.pending_source_spans = reassembly_dispatch.pending_source_spans(&segment.flow);
        }
        sink(record).map_err(|source| Error::Sink { number, source })?;

        Ok(())
    }

    pub fn finish<I>(
        mut self,
        interfaces: Vec<crate::capture_file::Interface>,
        mut ip_sink: I,
    ) -> Result<Summary, Error>
    where
        I: FnMut(IpEventRecord) -> Result<(), crate::error::BoundaryError>,
    {
        enforce_deadline(&self.deadline)?;
        let (frames_read, bytes_read) = (self.input.frames(), self.input.captured_bytes());
        for event in self.ip_dispatch.flush() {
            enforce_deadline(&self.deadline)?;
            ip_sink(IpEventRecord {
                number: frames_read,
                event,
            })
            .map_err(|source| Error::Sink {
                number: frames_read,
                source,
            })?;
        }
        enforce_deadline(&self.deadline)?;
        let (incomplete_sources, source_outcomes_omitted) = self
            .provenance
            .map(crate::analysis::provenance::Tracker::finish)
            .transpose()?
            .unwrap_or_default();
        let mut trailing_tcp_events = self.reassembly_dispatch.flush();
        if let Some(decryptor) = self.tls_decryptor.as_mut() {
            trailing_tcp_events =
                decryptor.flush(trailing_tcp_events, frames_read, &self.keylog)?;
        }
        Ok(Summary {
            incomplete_sources,
            source_outcomes_omitted,
            frames_read,
            bytes_read,
            frames_matched: self.frames_matched,
            truncated_frames: self.truncated_frames,
            capture_truncation: None,
            clock: self.clock.report().clone(),
            trailing_tcp_events,
            trailing_tls_secrets: self.pending_tls_secrets,
            ip_reassembly: self.ip_dispatch.report().clone(),
            interfaces,
            scopes: self.scopes.definitions().to_vec(),
        })
    }
}

struct FrameStage<'a> {
    decoder: &'a Dissector,
    deadline: &'a Deadline,
}

struct PhysicalFrame<'a> {
    decoded: &'a DecodedPacket,
    number: u64,
    now: Instant,
}

fn advance_ip_reassembly<I>(
    ip_dispatch: &mut IpDispatch,
    stage: &FrameStage<'_>,
    scopes: &mut Interner,
    frame: PhysicalFrame<'_>,
    ip_sink: &mut I,
    provenance: &mut Option<crate::analysis::provenance::Tracker>,
    physical_sources: Option<&crate::analysis::provenance::SourceSet>,
) -> Result<Vec<DerivedDatagram>, Error>
where
    I: FnMut(IpEventRecord) -> Result<(), crate::error::BoundaryError>,
{
    let PhysicalFrame {
        decoded,
        number,
        now,
    } = frame;
    let emit = |events: Vec<IpEvent>, sink: &mut I| -> Result<(), Error> {
        for event in events {
            enforce_deadline(stage.deadline)?;
            sink(IpEventRecord { number, event })
                .map_err(|source| Error::Sink { number, source })?;
        }
        Ok(())
    };

    let (expired, removed) = ip_dispatch.expire(now);
    emit(expired, ip_sink)?;
    if let Some(tracker) = provenance
        && removed
    {
        tracker.retire(|key| ip_dispatch.contains_datagram(key))?;
    }
    let fragments =
        ip_fragments(decoded, None, scopes).map_err(|source| Error::Scope { number, source })?;
    if let (Some(tracker), Some(sources)) = (provenance.as_mut(), physical_sources) {
        tracker.remember(&fragments, sources)?;
    }
    let (mut completed, events) = ip_dispatch
        .dispatch_physical(fragments, now)
        .map_err(|source| Error::IpReassembly { number, source })?;
    emit(events, ip_sink)?;

    let mut derived: Vec<DerivedDatagram> = Vec::new();
    let mut derived_memory_charge = 0;
    while let Some(datagram) = completed {
        enforce_deadline(stage.deadline)?;
        let source = derived.last().map_or(decoded, |derived| &derived.decoded);
        let budget = ip_dispatch
            .plan_derived_decode(derived_memory_charge, datagram.bytes.len())
            .map_err(|source| Error::IpReassembly { number, source })?;
        let sources = match provenance.as_mut() {
            Some(tracker) => tracker.completed(&datagram.key)?,
            None => None,
        };
        let mut next_derived = decode_derived(
            stage.decoder,
            source,
            datagram,
            number,
            budget.max_layers,
            budget.budget_reduced,
            ip_dispatch,
        )?;
        next_derived.sources = sources;
        let next_derived_memory_charge = ip_dispatch
            .charge_derived_memory(derived_memory_charge, budget.charge)
            .map_err(|source| Error::IpReassembly { number, source })?;
        let fragments = ip_fragments(
            &next_derived.decoded,
            Some((source, next_derived.scope)),
            scopes,
        )
        .map_err(|source| Error::Scope { number, source })?;
        if let (Some(tracker), Some(sources)) = (provenance.as_mut(), next_derived.sources.as_ref())
        {
            tracker.remember(&fragments, sources)?;
        }
        let (next_completed, events) = ip_dispatch
            .dispatch(fragments, now, next_derived_memory_charge)
            .map_err(|source| Error::IpReassembly { number, source })?;
        emit(events, ip_sink)?;
        derived.push(next_derived);
        derived_memory_charge = next_derived_memory_charge;
        completed = next_completed;
    }
    Ok(derived)
}

struct ElectedTransport<'a, T> {
    base: ScopeBase<'a>,
    decoded: &'a DecodedPacket,
    transport: T,
}

struct TransportViews<'a> {
    tcp: Option<ElectedTransport<'a, TcpTransport<'a>>>,
    udp: Option<ElectedTransport<'a, UdpTransport>>,
}

fn elect_transport_views<'a>(
    decoded: &'a DecodedPacket,
    derived: &'a [DerivedDatagram],
) -> TransportViews<'a> {
    let mut views = TransportViews {
        tcp: None,
        udp: None,
    };
    let physical = std::iter::once((None, decoded));
    let cascade = derived
        .iter()
        .map(|datagram| (Some(datagram.scope), &datagram.decoded));
    let mut previous = decoded;
    for (scope, view) in physical.chain(cascade) {
        let base = scope.map(|scope| (previous, scope));
        let found = transports(&view.packet);
        if let Some(transport) = found.tcp {
            views.tcp = Some(ElectedTransport {
                base,
                decoded: view,
                transport,
            });
        }
        if let Some(transport) = found.udp {
            views.udp = Some(ElectedTransport {
                base,
                decoded: view,
                transport,
            });
        }
        previous = view;
    }
    views
}

fn decode_derived(
    decoder: &Dissector,
    source: &DecodedPacket,
    datagram: CompletedDatagram,
    number: u64,
    max_layers: usize,
    budget_reduced: bool,
    ip_dispatch: &IpDispatch,
) -> Result<DerivedDatagram, Error> {
    let (scope, link_type) = match &datagram.key {
        DatagramKey::Ipv4(key) => (key.scope, LinkType::IPV4),
        DatagramKey::Ipv6(key) => (key.scope, LinkType::IPV6),
    };
    let timestamp = source
        .frame
        .timestamp
        .ok_or(Error::TimestampUnavailable { number })?;
    let mut frame = Frame::new(Some(timestamp), link_type, datagram.bytes.clone())
        .map_err(|source| Error::DerivedFrame { number, source })?;
    frame.interface = source.frame.interface;
    frame.direction = source.frame.direction;
    let decoded = decoder
        .decode(
            frame,
            crate::decode::Options {
                limits: crate::packet::Limits {
                    max_layers,
                    max_packet_size: datagram.bytes.len(),
                },
            },
        )
        .map_err(|source| {
            if budget_reduced
                && matches!(&source, crate::decode::Error::LayerLimit { limit } if *limit == max_layers)
            {
                Error::IpReassembly {
                    number,
                    source: ip_dispatch.aggregate_memory_error(),
                }
            } else {
                Error::DerivedDecode { number, source }
            }
        })?;
    Ok(DerivedDatagram {
        sources: None,
        decoded,
        scope,
        fragment_count: datagram.fragment_count,
        unique_bytes: datagram.unique_bytes,
        payload_bytes: datagram.final_payload_length,
        replayed_prefix_layers: replayed_ip_prefix_layers(source),
    })
}

fn enforce_deadline(deadline: &Deadline) -> Result<(), Error> {
    deadline.enforce().map_err(Error::from)
}
