// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::io::{Read, Seek};
use std::sync::Arc;

use crate::budget::{Cancellation, Deadline};
use crate::frame::Frame;

use super::classic::{PcapState, pcap_layout, read_next_pcap_record, read_pcap_header};
use super::error::Error;
use super::format::{Endianness, Format};
use super::header::{CaptureHeader, Interface, PcapNgOption, Section};
use super::limits::{ReaderLimits, TruncationPolicy};
use super::pcapng::{
    PcapNgState, read_next_initial_pcapng_metadata_record, read_next_pcapng_record,
    read_section_header_after_type,
};
use super::record::{CaptureRecord, MetadataBlockKind, RecordKind};
use super::wire::{PCAPNG_SECTION_HEADER, Subnanosecond, read_exact_or_eof};

pub(super) const DECLARED_FCS: &str = "declared frame check sequence";

pub(super) enum ReaderState {
    Pcap(PcapState),
    PcapNg(PcapNgState),
}

/// Details recorded when a reader recovers from a truncated trailing record or
/// an early end of a finite-length PCAPNG section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TruncationNotice {
    pub context: &'static str,
    pub expected: u64,
    pub actual: u64,
}

impl fmt::Display for TruncationNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "truncated {}: expected {} bytes, found {}; recovered preceding complete records",
            self.context, self.expected, self.actual
        )
    }
}

pub(super) enum RecordError {
    ShortRead {
        context: &'static str,
        expected: usize,
        actual: usize,
    },
    SectionEndedEarly {
        remaining: u64,
    },
    Other(Error),
}

impl RecordError {
    pub(super) fn from_io_read(error: Error) -> Self {
        match error {
            Error::Truncated {
                context,
                expected,
                actual,
            } => Self::ShortRead {
                context,
                expected,
                actual,
            },
            other => Self::Other(other),
        }
    }

    pub(super) fn into_error(self) -> Error {
        match self {
            Self::ShortRead {
                context,
                expected,
                actual,
            } => Error::Truncated {
                context,
                expected,
                actual,
            },
            Self::SectionEndedEarly { remaining } => Error::SectionEndedEarly { remaining },
            Self::Other(error) => error,
        }
    }

    pub(super) fn into_truncation_notice(self) -> Result<TruncationNotice, Error> {
        match self {
            Self::ShortRead {
                context,
                expected,
                actual,
            } => Ok(TruncationNotice {
                context,
                expected: u64::try_from(expected).unwrap_or(u64::MAX),
                actual: u64::try_from(actual).unwrap_or(u64::MAX),
            }),
            Self::SectionEndedEarly { remaining } => Ok(TruncationNotice {
                context: "pcapng section",
                expected: remaining,
                actual: 0,
            }),
            Self::Other(error) => Err(error),
        }
    }
}

impl From<Error> for RecordError {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

/// Streaming capture reader; construction consumes only the container header.
pub struct Reader<R> {
    inner: R,
    state: ReaderState,
    header: CaptureHeader,
    interfaces: Vec<Interface>,
    declares_fcs: bool,
    limits: ReaderLimits,
    scratch: Vec<u8>,
    finished: bool,
    truncation_notice: Option<TruncationNotice>,
    cancellation: Option<Cancellation>,
    deadline: Option<Arc<Deadline>>,
}

impl<R: Read> Reader<R> {
    pub fn with_limits(inner: R, limits: ReaderLimits) -> Result<Self, Error> {
        Self::with_control(inner, limits, None)
    }

    pub fn with_control(
        inner: R,
        limits: ReaderLimits,
        control: Option<Arc<Deadline>>,
    ) -> Result<Self, Error> {
        if let Some(control) = &control {
            control.enforce()?;
        }
        let result = Self::read_header(inner, limits, control.clone());
        if let Some(control) = &control {
            control.enforce()?;
        }
        result
    }

    fn read_header(
        mut inner: R,
        limits: ReaderLimits,
        deadline: Option<Arc<Deadline>>,
    ) -> Result<Self, Error> {
        let max_size = limits.max_size;
        let max_total_interfaces = limits.max_total_interfaces;
        let mut scratch = Vec::new();
        let mut magic = [0_u8; 4];
        if !read_exact_or_eof(&mut inner, &mut magic, "capture magic")? {
            return Err(Error::EmptyInput);
        }

        let (state, header) = match magic {
            PCAPNG_SECTION_HEADER => {
                let header = read_section_header_after_type(
                    &mut inner,
                    max_size,
                    limits.max_options_per_block,
                    &mut scratch,
                )?;
                let section = Section {
                    index: 0,
                    endianness: header.endianness,
                    major: header.major,
                    minor: header.minor,
                    length: header.length,
                    options: header.options.clone(),
                    raw: header.raw.clone(),
                };
                (
                    ReaderState::PcapNg(PcapNgState::new(header)),
                    CaptureHeader::PcapNg(section),
                )
            }
            magic => {
                let Some((endianness, precision)) = pcap_layout(magic) else {
                    return Err(Error::UnrecognizedFormat { magic });
                };
                let (state, header) = read_pcap_header(&mut inner, magic, endianness, precision)?;
                (ReaderState::Pcap(state), CaptureHeader::Pcap(header))
            }
        };

        let interfaces = match &state {
            ReaderState::Pcap(state) => vec![state.interface()],
            ReaderState::PcapNg(_) => Vec::new(),
        };
        if interfaces.len() > max_total_interfaces {
            return Err(Error::TotalInterfaceLimit {
                limit: max_total_interfaces,
            });
        }

        let declares_fcs = matches!(&header, CaptureHeader::Pcap(header) if header.declares_fcs());
        Ok(Self {
            inner,
            state,
            header,
            interfaces,
            declares_fcs,
            limits,
            scratch,
            finished: false,
            truncation_notice: None,
            cancellation: None,
            deadline,
        })
    }

    #[must_use]
    pub fn with_cancellation(mut self, cancellation: Cancellation) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    pub(crate) fn deadline(&self) -> Option<Arc<Deadline>> {
        self.deadline.clone()
    }

    pub(crate) fn cancellation(&self) -> Option<Cancellation> {
        self.cancellation.clone()
    }

    pub(crate) fn replace_deadline(&mut self, deadline: Option<Arc<Deadline>>) {
        self.deadline = deadline;
    }

    fn check_interrupted(&self) -> Result<(), Error> {
        if let Some(signal) = &self.cancellation {
            signal.check()?;
        }
        if let Some(deadline) = &self.deadline {
            deadline.enforce()?;
        }
        Ok(())
    }

    pub fn format(&self) -> Format {
        self.header.format()
    }

    pub fn endianness(&self) -> Endianness {
        match &self.state {
            ReaderState::Pcap(state) => state.endianness(),
            ReaderState::PcapNg(state) => state.endianness(),
        }
    }

    pub fn interfaces(&self) -> &[Interface] {
        &self.interfaces
    }

    pub(super) fn limits(&self) -> ReaderLimits {
        self.limits
    }

    pub(crate) fn allows_tail_recovery(&self) -> bool {
        self.limits.truncation == TruncationPolicy::RecoverTail
    }

    pub fn header(&self) -> &CaptureHeader {
        &self.header
    }

    #[must_use]
    pub fn truncation_notice(&self) -> Option<TruncationNotice> {
        self.truncation_notice
    }

    /// Fails with [`Error::TransformMetadata`] when a record read so far
    /// declares a frame check sequence that frames still carry, which a PCAPNG re-encoding
    /// without that declaration would expose as payload.
    pub fn refuse_declared_fcs(&self) -> Result<(), Error> {
        if self.declares_fcs {
            return Err(Error::TransformMetadata(DECLARED_FCS));
        }
        Ok(())
    }

    pub fn declares_fcs(&self) -> bool {
        self.declares_fcs
    }

    /// Reads initial PCAPNG metadata blocks before the first packet block or next section,
    /// without consuming packet payloads. Marks the reader finished once a packet block,
    /// subsequent section, or EOF is reached. Classic PCAP returns `Ok(None)` immediately.
    pub fn next_initial_metadata_record(&mut self) -> Result<Option<CaptureRecord>, Error> {
        if self.finished {
            return Ok(None);
        }
        self.check_interrupted()?;
        let result = match &mut self.state {
            ReaderState::Pcap(_) => Ok(None),
            ReaderState::PcapNg(state) => read_next_initial_pcapng_metadata_record(
                &mut self.inner,
                state,
                &mut self.interfaces,
                &self.limits,
            ),
        }
        .map_err(|error| {
            self.check_interrupted()
                .err()
                .map_or(error, RecordError::Other)
        });
        self.check_interrupted()?;
        match result {
            Ok(Some(record)) => {
                self.declares_fcs |= record.packet_declares_fcs
                    || matches!(
                        &record.kind,
                        RecordKind::Metadata(MetadataBlockKind::InterfaceDescription { options, .. })
                            if options.iter().any(PcapNgOption::declares_fcs)
                    );
                Ok(Some(record))
            }
            Ok(None) => {
                self.finished = true;
                Ok(None)
            }
            Err(error) if self.limits.truncation == TruncationPolicy::RecoverTail => {
                self.finished = true;
                match error.into_truncation_notice() {
                    Ok(notice) => {
                        self.truncation_notice = Some(notice);
                        Ok(None)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => {
                self.finished = true;
                Err(error.into_error())
            }
        }
    }

    /// Returns a source record, rejecting timestamps that cannot be represented exactly.
    pub fn next_record(&mut self) -> Result<Option<CaptureRecord>, Error> {
        self.next_record_with(super::pcapng::PacketRead::Record(Subnanosecond::Reject))
    }

    /// Returns a source record, flooring sub-nanosecond PCAPNG timestamps to whole nanoseconds
    /// before converting to the platform's `SystemTime` precision.
    pub fn next_record_flooring(&mut self) -> Result<Option<CaptureRecord>, Error> {
        self.next_record_with(super::pcapng::PacketRead::Record(Subnanosecond::Floor))
    }

    fn next_record_with(
        &mut self,
        read: super::pcapng::PacketRead,
    ) -> Result<Option<CaptureRecord>, Error> {
        if self.finished {
            return Ok(None);
        }
        let result = self.read_record(read);
        match result {
            Ok(record) => {
                if record.is_none() {
                    self.finished = true;
                }
                Ok(record)
            }
            Err(error) if self.limits.truncation == TruncationPolicy::RecoverTail => {
                self.finished = true;
                match error.into_truncation_notice() {
                    Ok(notice) => {
                        self.truncation_notice = Some(notice);
                        Ok(None)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => {
                self.finished = true;
                Err(error.into_error())
            }
        }
    }

    fn read_record(
        &mut self,
        read: super::pcapng::PacketRead,
    ) -> Result<Option<CaptureRecord>, RecordError> {
        self.check_interrupted()?;
        let record = match &mut self.state {
            ReaderState::Pcap(state) => {
                read_next_pcap_record(&mut self.inner, state, self.limits.max_size)
            }
            ReaderState::PcapNg(state) => read_next_pcapng_record(
                &mut self.inner,
                state,
                &mut self.interfaces,
                &self.limits,
                &mut self.scratch,
                read,
            ),
        }
        .map_err(|error| {
            self.check_interrupted()
                .err()
                .map_or(error, RecordError::Other)
        })?;
        self.check_interrupted()?;
        self.declares_fcs |= record.as_ref().is_some_and(|record| {
            record.packet_declares_fcs
                || matches!(
                    &record.kind,
                    RecordKind::Metadata(MetadataBlockKind::InterfaceDescription { options, .. })
                        if options.iter().any(PcapNgOption::declares_fcs)
                )
        });
        Ok(record)
    }

    /// Floors PCAPNG timestamps to whole nanoseconds before converting to the platform's
    /// `SystemTime` precision.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, Error> {
        self.next_frame_with(Subnanosecond::Floor, |_, _| Ok(()))
    }

    /// Rejects PCAPNG timestamps that fall between whole nanoseconds.
    pub fn next_exact_frame(&mut self) -> Result<Option<Frame>, Error> {
        self.next_frame_with(Subnanosecond::Reject, |_, _| Ok(()))
    }

    /// Floors PCAPNG timestamps like [`Self::next_frame`], invoking `on_secret`
    /// for each PCAPNG Decryption Secrets Block encountered before the frame or EOF.
    pub fn next_frame_observing_secrets<F>(&mut self, on_secret: F) -> Result<Option<Frame>, Error>
    where
        F: FnMut(u32, &[u8]) -> Result<(), Error>,
    {
        self.next_frame_with(Subnanosecond::Floor, on_secret)
    }

    /// Rejects sub-nanosecond timestamps like [`Self::next_exact_frame`], invoking
    /// `on_secret` for each PCAPNG Decryption Secrets Block encountered before the frame or EOF.
    pub fn next_exact_frame_observing_secrets<F>(
        &mut self,
        on_secret: F,
    ) -> Result<Option<Frame>, Error>
    where
        F: FnMut(u32, &[u8]) -> Result<(), Error>,
    {
        self.next_frame_with(Subnanosecond::Reject, on_secret)
    }

    fn next_frame_with<F>(
        &mut self,
        subnanosecond: Subnanosecond,
        mut on_secret: F,
    ) -> Result<Option<Frame>, Error>
    where
        F: FnMut(u32, &[u8]) -> Result<(), Error>,
    {
        while let Some(record) =
            self.next_record_with(super::pcapng::PacketRead::Frame(subnanosecond))?
        {
            if let Some((secrets_type, data)) = record.decryption_secrets() {
                on_secret(secrets_type, data)?;
            }
            if let Some(frame) = record.frame {
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }

    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Iterator for Reader<R> {
    type Item = Result<Frame, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.next_frame() {
            Ok(Some(frame)) => Some(Ok(frame)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        }
    }
}

impl<R: Read + Seek> Reader<R> {
    pub fn rewind(&mut self) -> Result<(), Error> {
        self.finished = true;
        self.check_interrupted()?;
        self.inner.rewind().map_err(|error| {
            self.check_interrupted()
                .err()
                .unwrap_or_else(|| error.into())
        })?;
        self.check_interrupted()?;
        let control = Arc::new(
            Deadline::new(std::time::Duration::MAX)
                .with_parent(self.deadline.clone())
                .with_cancellation(self.cancellation.clone()),
        );
        let fresh = Reader::with_control(&mut self.inner, self.limits, Some(control))?;
        self.state = fresh.state;
        self.header = fresh.header;
        self.interfaces = fresh.interfaces;
        self.declares_fcs = fresh.declares_fcs;
        self.scratch = fresh.scratch;
        self.truncation_notice = None;
        self.check_interrupted()?;
        self.finished = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
