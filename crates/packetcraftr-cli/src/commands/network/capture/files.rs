// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Slots retain owned file handles so explicit ring reuse never opens or
//! truncates an unrelated pre-existing pathname.

use crate::command_options::Compression;
use crate::invocation::Invocation;
use crate::output::capture::{File as FileReport, Files as FilesReport, Retention};
use crate::staged_output::OutputDirectory;
use packetcraftr::capture::Source;
use packetcraftr_core::{
    capture_file::{self, compression},
    error::{BoundaryError, Classification, Classified, Kind},
    frame::Frame,
};
use std::{
    fs::File,
    io::{self, Seek, Write},
    mem,
    path::{Path, PathBuf},
    time::Duration,
};

pub(super) const MAX_FILES: usize = 64;
const WRITE_BUFFER_BYTES: usize = 64 * 1024;
#[derive(Clone, Debug)]
pub(super) struct Options {
    pub(super) path: PathBuf,
    pub(super) compression: Compression,
    pub(super) rotate_bytes: Option<u64>,
    pub(super) rotate_after: Option<Duration>,
    pub(super) max_files: usize,
    pub(super) retention: Retention,
}
impl Options {
    pub(super) fn validate(&self) -> Result<(), Error> {
        if self.max_files == 0
            || self.max_files > MAX_FILES
            || self.rotate_bytes == Some(0)
            || self.rotate_after.is_some_and(|duration| {
                packetcraftr_core::budget::duration_violation(
                    duration,
                    packetcraftr_netio::deadline::MAX_WAIT,
                )
            })
        {
            return Err(Error::Invalid(
                "rotation requires positive byte/time limits and 1..=64 files",
            ));
        }
        if !self.rotating() && (self.max_files != 1 || self.retention == Retention::Ring) {
            return Err(Error::Invalid(
                "multiple files or ring retention require a rotation threshold",
            ));
        }
        let parent = parent(&self.path);
        if !parent.is_dir() {
            return Err(Error::Invalid(
                "capture output parent must be an existing directory",
            ));
        }
        for slot in 0..self.max_files {
            let path = self.slot_path(slot)?;
            if path.try_exists().map_err(|source| Error::Io {
                path: path.clone(),
                source,
            })? {
                return Err(Error::Exists(path));
            }
        }
        Ok(())
    }
    fn rotating(&self) -> bool {
        self.rotate_bytes.is_some() || self.rotate_after.is_some()
    }
    fn slot_path(&self, slot: usize) -> Result<PathBuf, Error> {
        if !self.rotating() {
            return Ok(self.path.clone());
        }
        let mut name = self
            .path
            .file_stem()
            .ok_or(Error::Invalid("capture output needs a file name"))?
            .to_os_string();
        name.push(format!(".{:06}", slot + 1));
        if let Some(extension) = self.path.extension() {
            name.push(".");
            name.push(extension);
        }
        Ok(parent(&self.path).join(name))
    }
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}
#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("invalid capture files: {0}")]
    Invalid(&'static str),
    #[error("capture output already exists: {}",.0.display())]
    Exists(PathBuf),
    #[error("capture file {}",.path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Staged(Box<BoundaryError>),
    #[error(transparent)]
    Capture(#[from] capture_file::Error),
    #[error(transparent)]
    Compression(#[from] compression::Error),
    #[error(
        "one capture frame with file metadata needs {required} bytes, above --rotate-bytes {limit}"
    )]
    FrameTooLarge { required: u64, limit: u64 },
    #[error("capture rotation counters overflowed")]
    Counters,
    #[error("capture rotation elapsed time regressed")]
    ElapsedRegressed,
    #[error("capture file sink has no initialized source metadata")]
    State,
}
impl Classified for Error {
    fn classification(&self) -> Classification {
        match self {
            Self::Staged(source) => source.classification(),
            Self::Capture(source) => source.classification(),
            Self::Compression(source) => source.classification(),
            Self::Io { .. } | Self::Exists(_) => Classification::new(
                packetcraftr_core::error::Code::IoCaptureFile,
                Kind::Io,
                None,
            ),
            Self::Invalid(_) => {
                Classification::new(crate::code::CliCaptureFiles, Kind::Usage, None)
            }
            Self::FrameTooLarge { .. } => {
                Classification::new(crate::code::PolicyCaptureFileBytes, Kind::Policy, None)
            }
            Self::State | Self::Counters | Self::ElapsedRegressed => {
                Classification::new(crate::code::InternalCaptureFiles, Kind::Internal, None)
            }
        }
    }

    fn causes(&self) -> Vec<String> {
        match self {
            Self::Staged(source) => source.causes(),
            _ => packetcraftr_core::error::source_chain(self),
        }
    }
}
struct Counted<W> {
    inner: W,
    bytes: u64,
}
impl<W: Write> Counted<W> {
    fn counted(
        &mut self,
        requested: u64,
        write: impl FnOnce(&mut W) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let overflow = || io::Error::other("capture byte counter overflow");
        self.bytes.checked_add(requested).ok_or_else(overflow)?;
        let written = write(&mut self.inner)?;
        self.bytes = self
            .bytes
            .checked_add(written as u64)
            .ok_or_else(overflow)?;
        Ok(written)
    }
}
impl<W: Write> Write for Counted<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.counted(bytes.len() as u64, |inner| inner.write(bytes))
    }
    fn write_vectored(&mut self, parts: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let requested = parts.iter().map(|part| part.len() as u64).sum();
        self.counted(requested, |inner| inner.write_vectored(parts))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
struct Slot {
    handle: File,
    report: FileReport,
}
fn fresh_report(path: String, slot: usize, generation: u64) -> FileReport {
    FileReport {
        path,
        slot: slot as u32,
        generation,
        frames: 0,
        capture_bytes: 0,
        encoded_bytes: None,
        first_source_frame: None,
        last_source_frame: None,
        finalized: false,
    }
}
struct Active {
    failed: bool,
    writer: capture_file::Writer<Counted<compression::Output<io::BufWriter<File>>>>,
    slot: usize,
    opened_at: Duration,
}
pub(super) struct Files {
    invocation: Invocation,
    directory: OutputDirectory,
    options: Options,
    budget: capture_file::Budget,
    sources: Vec<Source>,
    slots: Vec<Slot>,
    active: Option<Active>,
    header_bytes: u64,
    generation: u64,
    discarded_files: u64,
    discarded_frames: u64,
    discarded_bytes: u64,
    last_elapsed: Duration,
    stopped: bool,
}
impl Files {
    pub(super) fn new(
        invocation: &Invocation,
        options: Options,
        limits: capture_file::Limits,
    ) -> Result<Self, Error> {
        options.validate()?;
        let directory = OutputDirectory::open(parent(&options.path))
            .map_err(|error| Error::Staged(Box::new(error.into_boundary_error())))?;
        Ok(Self {
            invocation: invocation.clone(),
            directory,
            options,
            budget: capture_file::Budget::new(limits)?,
            sources: Vec::new(),
            slots: Vec::new(),
            active: None,
            header_bytes: 0,
            generation: 0,
            discarded_files: 0,
            discarded_frames: 0,
            discarded_bytes: 0,
            last_elapsed: Duration::ZERO,
            stopped: false,
        })
    }
    pub(super) fn initialize(&mut self, sources: Vec<Source>) -> Result<(), Error> {
        if self.active.is_some() || !self.sources.is_empty() || sources.is_empty() {
            return Err(Error::State);
        }
        self.sources = sources;
        let preview = super::writer::initialize(
            Counted {
                inner: io::sink(),
                bytes: 0,
            },
            capture_file::Format::PcapNg,
            &self.sources,
            self.budget.limits(),
        )?;
        self.header_bytes = preview.into_inner().bytes;
        if let Some(limit) = self.options.rotate_bytes
            && self.header_bytes > limit
        {
            return Err(Error::FrameTooLarge {
                required: self.header_bytes,
                limit,
            });
        }
        self.open(0, Duration::ZERO)
    }
    pub(super) fn write(
        &mut self,
        frame: &Frame,
        source_frame: u64,
        elapsed: Duration,
    ) -> Result<packetcraftr::capture::Control, Error> {
        let source_frame =
            crate::output::frame::SourceFrame::try_from(source_frame).map_err(|_| Error::State)?;
        if self.stopped {
            return Ok(packetcraftr::capture::Control::StopBefore);
        }
        if elapsed < self.last_elapsed {
            return Err(Error::ElapsedRegressed);
        }
        self.last_elapsed = elapsed;
        let budget = self.budget.after(frame.captured_length())?;
        let active = self.active.as_ref().ok_or(Error::State)?;
        let frame_bytes = active.writer.encoded_frame_size(frame)? as u64;
        let required = self
            .header_bytes
            .checked_add(frame_bytes)
            .ok_or(Error::FrameTooLarge {
                required: u64::MAX,
                limit: self.options.rotate_bytes.unwrap_or(u64::MAX),
            })?;
        if let Some(limit) = self.options.rotate_bytes
            && required > limit
        {
            return Err(Error::FrameTooLarge { required, limit });
        }
        let size_boundary = self
            .options
            .rotate_bytes
            .is_some_and(|limit| active.writer.get_ref().bytes.saturating_add(frame_bytes) > limit);
        let time_boundary = self
            .options
            .rotate_after
            .is_some_and(|interval| elapsed.saturating_sub(active.opened_at) >= interval);
        if active.writer.frames_written() > 0 && (size_boundary || time_boundary) {
            self.finish()?;
            let slot = if self.slots.len() < self.options.max_files {
                self.slots.len()
            } else if self.options.retention == Retention::Ring {
                (self.generation % self.options.max_files as u64) as usize
            } else {
                self.stopped = true;
                return Ok(packetcraftr::capture::Control::StopBefore);
            };
            self.open(slot, elapsed)?;
        }
        let active = self.active.as_mut().ok_or(Error::State)?;
        if let Err(error) = active.writer.write_frame(frame) {
            active.failed = matches!(error, capture_file::Error::Io(_));
            return Err(error.into());
        }
        let report = &mut self.slots[active.slot].report;
        report.frames = active.writer.frames_written();
        report.capture_bytes = active.writer.get_ref().bytes;
        report.first_source_frame.get_or_insert(source_frame);
        report.last_source_frame = Some(source_frame);
        let capture_bytes = report.capture_bytes;
        self.budget = budget;
        if self.options.retention == Retention::Stop
            && self.slots.len() == self.options.max_files
            && self
                .options
                .rotate_bytes
                .is_some_and(|limit| capture_bytes == limit)
        {
            self.stopped = true;
            Ok(packetcraftr::capture::Control::StopAfter)
        } else {
            Ok(packetcraftr::capture::Control::Continue)
        }
    }
    fn open(&mut self, slot: usize, elapsed: Duration) -> Result<(), Error> {
        let generation = self.generation.checked_add(1).ok_or(Error::Counters)?;
        if slot == self.slots.len() {
            let path = self.options.slot_path(slot)?;
            let name = path
                .file_name()
                .ok_or(Error::Invalid("capture output needs a file name"))?;
            let staged = self
                .directory
                .stage(&self.invocation, name)
                .map_err(|error| Error::Staged(Box::new(error.into_boundary_error())))?;
            let (_, handle) = staged
                .persist_open()
                .map_err(|error| Error::Staged(Box::new(error.into_boundary_error())))?;
            self.slots.push(Slot {
                handle,
                report: fresh_report(path.display().to_string(), slot, generation),
            });
        } else {
            let previous = &self.slots[slot].report;
            let discarded_files = self.discarded_files.checked_add(1).ok_or(Error::Counters)?;
            let discarded_frames = self
                .discarded_frames
                .checked_add(previous.frames)
                .ok_or(Error::Counters)?;
            let discarded_bytes = self
                .discarded_bytes
                .checked_add(previous.capture_bytes)
                .ok_or(Error::Counters)?;
            let file = &mut self.slots[slot];
            file.handle.rewind().map_err(|source| Error::Io {
                path: PathBuf::from(&file.report.path),
                source,
            })?;
            file.handle.set_len(0).map_err(|source| Error::Io {
                path: PathBuf::from(&file.report.path),
                source,
            })?;
            self.discarded_files = discarded_files;
            self.discarded_frames = discarded_frames;
            self.discarded_bytes = discarded_bytes;
            file.report = fresh_report(mem::take(&mut file.report.path), slot, generation);
        }
        self.generation = generation;
        let file = &mut self.slots[slot];
        let handle = file.handle.try_clone().map_err(|source| Error::Io {
            path: PathBuf::from(&file.report.path),
            source,
        })?;
        let output = Counted {
            inner: compression::Output::new(
                io::BufWriter::with_capacity(WRITE_BUFFER_BYTES, handle),
                self.options.compression.format(),
            )?,
            bytes: 0,
        };
        let writer = super::writer::initialize(
            output,
            capture_file::Format::PcapNg,
            &self.sources,
            self.budget.limits(),
        )?;
        self.header_bytes = writer.get_ref().bytes;
        file.report.capture_bytes = self.header_bytes;
        self.active = Some(Active {
            failed: false,
            writer,
            slot,
            opened_at: elapsed,
        });
        Ok(())
    }
    pub(super) fn finish(&mut self) -> Result<(), Error> {
        let Some(active) = self.active.take() else {
            return Ok(());
        };
        let slot = &mut self.slots[active.slot];
        slot.report.capture_bytes = active.writer.get_ref().bytes;
        let output = active.writer.into_inner();
        let finalized = output.inner.finish();
        if let Ok(handle) = &finalized {
            handle.get_ref().sync_all().map_err(|source| Error::Io {
                path: PathBuf::from(&slot.report.path),
                source,
            })?;
        }
        slot.report.encoded_bytes = Some(
            slot.handle
                .metadata()
                .map_err(|source| Error::Io {
                    path: PathBuf::from(&slot.report.path),
                    source,
                })?
                .len(),
        );
        finalized?;
        slot.report.finalized = !active.failed;
        Ok(())
    }
    pub(super) fn report(&self) -> FilesReport {
        let mut files: Vec<_> = self
            .slots
            .iter()
            .map(|slot| {
                let mut report = slot.report.clone();
                if let Ok(metadata) = slot.handle.metadata() {
                    report.encoded_bytes = Some(metadata.len());
                }
                report
            })
            .collect();
        files.sort_by_key(|file| file.generation);
        FilesReport {
            retention: self.options.retention,
            compression: self.options.compression.format().into(),
            rotate_bytes: self.options.rotate_bytes,
            rotate_interval_ms: self
                .options
                .rotate_after
                .map(|duration| duration.as_millis() as u64),
            maximum_files: self.options.max_files,
            files,
            frames_written: self.budget.frames(),
            captured_bytes_written: self.budget.captured_bytes(),
            discarded_files: self.discarded_files,
            discarded_frames: self.discarded_frames,
            discarded_capture_bytes: self.discarded_bytes,
            stopped_at_retention_limit: self.stopped,
        }
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::Counted;
    use std::io::{self, IoSlice, Write};

    struct Short {
        accepted: Vec<u8>,
        limit: usize,
    }
    impl Write for Short {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.write_vectored(&[IoSlice::new(bytes)])
        }
        fn write_vectored(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
            let available = parts.iter().flat_map(|part| part.iter()).take(self.limit);
            let before = self.accepted.len();
            self.accepted.extend(available);
            Ok(self.accepted.len() - before)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn vectored_writes_count_only_bytes_the_inner_writer_accepted() {
        let mut counted = Counted {
            inner: Short {
                accepted: Vec::new(),
                limit: 5,
            },
            bytes: 0,
        };
        let parts = [
            IoSlice::new(b"abc"),
            IoSlice::new(b"defg"),
            IoSlice::new(b"hi"),
        ];
        assert_eq!(counted.write_vectored(&parts).unwrap(), 5);
        assert_eq!(counted.write_vectored(&parts[1..]).unwrap(), 5);
        assert_eq!(counted.inner.accepted, b"abcdedefgh");
        assert_eq!(counted.bytes, 10);
    }
}
