// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::path::Path;

use packetcraftr_core as core;
use packetcraftr_core::capture_file::{Reader, ReaderLimits, TruncationNotice, TruncationPolicy};
use packetcraftr_core::diagnostic::{Diagnostic, Severity};

pub(crate) const TRUNCATION_DIAGNOSTIC_CODE: &str = "capture.truncated";

pub(crate) fn truncation_diagnostic(notice: TruncationNotice) -> Diagnostic {
    Diagnostic::new(
        Severity::Warning,
        TRUNCATION_DIAGNOSTIC_CODE,
        notice.to_string(),
    )
}

pub(crate) fn labeled_truncation_diagnostic(
    label: impl std::fmt::Display,
    notice: TruncationNotice,
) -> Diagnostic {
    Diagnostic::new(
        Severity::Warning,
        TRUNCATION_DIAGNOSTIC_CODE,
        format!("{label}: {notice}"),
    )
}

pub(crate) fn truncation_diagnostics(notice: Option<TruncationNotice>) -> Vec<Diagnostic> {
    notice.into_iter().map(truncation_diagnostic).collect()
}

pub(crate) fn emit_truncation_warning_stderr(
    notice: Option<TruncationNotice>,
) -> Result<(), CliError> {
    if let Some(notice) = notice {
        crate::terminal::render_diagnostics_stderr(&[truncation_diagnostic(notice)])?;
    }
    Ok(())
}

use super::bounded::{InputKind, open_file, redirected_stdin};
use super::fingerprint::{self, ByteCounter, Fingerprint};
use super::source::{Source, interrupted_or, is_stdin_path};
use crate::command_options::OfflineCaptureLimits;
use crate::errors::CliError;
use crate::output::stream::OutputBatch;

fn capture_source(control: &crate::invocation::Control, path: &Path) -> Result<Source, CliError> {
    control.check()?;
    if is_stdin_path(path) {
        redirected_stdin(control, InputKind::Capture)
    } else {
        open_file(control, path)
    }
}

pub(crate) fn open_capture(
    control: &crate::invocation::Control,
    output: &crate::invocation::StreamEncoder,
    path: &Path,
    limits: OfflineCaptureLimits,
) -> Result<Reader<Box<dyn Read>>, CliError> {
    let source = capture_source(control, path)?;
    output.observe_input(output_batch(source.is_regular_file()));
    capture_reader(control, source, limits)
}

fn output_batch(input_is_regular_file: bool) -> OutputBatch {
    output_batch_for(
        input_is_regular_file,
        io::stdout().is_terminal(),
        stdout_is_regular_file(),
    )
}

const fn output_batch_for(
    input_is_regular_file: bool,
    stdout_is_terminal: bool,
    stdout_is_regular_file: bool,
) -> OutputBatch {
    if !input_is_regular_file || stdout_is_terminal {
        return OutputBatch::None;
    }
    if stdout_is_regular_file {
        return OutputBatch::RegularFile;
    }
    OutputBatch::Stream
}

#[cfg(unix)]
fn fd_is_regular_file(fd: impl std::os::fd::AsFd) -> bool {
    rustix::fs::fstat(fd).is_ok_and(|stat| {
        rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile
    })
}

#[cfg(unix)]
fn stdout_is_regular_file() -> bool {
    fd_is_regular_file(io::stdout())
}

#[cfg(not(unix))]
const fn stdout_is_regular_file() -> bool {
    false
}

pub(crate) fn open_capture_hashed(
    control: &crate::invocation::Control,
    path: &Path,
    limits: OfflineCaptureLimits,
) -> Result<(Reader<Box<dyn Read>>, Fingerprint), CliError> {
    let (source, fingerprint) = fingerprint::Hashed::new(capture_source(control, path)?);
    Ok((capture_reader(control, source, limits)?, fingerprint))
}

pub(crate) struct CaptureInfoInput {
    pub(crate) reader: Reader<Box<dyn Read>>,
    pub(crate) compression: core::capture_file::compression::Format,
    pub(crate) file_size: Option<u64>,
    pub(crate) fingerprint: Option<Fingerprint>,
    pub(crate) encoded_bytes: Option<ByteCounter>,
}

pub(crate) fn open_capture_for_info(
    control: &crate::invocation::Control,
    path: &Path,
    limits: OfflineCaptureLimits,
    hash: bool,
) -> Result<CaptureInfoInput, CliError> {
    let source = capture_source(control, path)?;
    let file_size = source.regular_file_len();
    let bounds = limits.reader_bounds();
    let compression_limits = core::capture_file::compression::Limits {
        max_decoded_bytes: bounds.max_decoded_bytes,
        max_encoded_bytes: bounds.max_encoded_bytes,
        ..Default::default()
    };
    if hash {
        let (hashed, fingerprint) = fingerprint::Hashed::new(source);
        let input = core::capture_file::compression::Input::new(hashed, compression_limits)
            .map_err(|error| interrupted_or(control, CliError::classified(error)))?;
        let compression = input.format();
        let reader = bounded_reader(control, Box::new(input) as Box<dyn Read>, limits)?;
        Ok(CaptureInfoInput {
            reader,
            compression,
            file_size,
            fingerprint: Some(fingerprint),
            encoded_bytes: None,
        })
    } else {
        let (counted, encoded_bytes) = fingerprint::Counted::new(source);
        let input = core::capture_file::compression::Input::new(counted, compression_limits)
            .map_err(|error| interrupted_or(control, CliError::classified(error)))?;
        let compression = input.format();
        let reader = bounded_reader(control, Box::new(input) as Box<dyn Read>, limits)?;
        Ok(CaptureInfoInput {
            reader,
            compression,
            file_size,
            fingerprint: None,
            encoded_bytes: Some(encoded_bytes),
        })
    }
}

pub(crate) fn open_capture_file(
    control: &crate::invocation::Control,
    path: &Path,
    limits: OfflineCaptureLimits,
) -> Result<Reader<Box<dyn Read>>, CliError> {
    capture_reader(control, open_file(control, path)?, limits)
}

pub(crate) fn snapshot_capture<R: Read>(
    control: &crate::invocation::Control,
    input: &mut Reader<R>,
    capture_limits: OfflineCaptureLimits,
    limits: core::capture_file::Limits,
) -> Result<Reader<io::BufReader<File>>, CliError> {
    use core::capture_file;
    control.check()?;
    let snapshot = tempfile::tempfile()
        .map_err(capture_file::Error::from)
        .map_err(CliError::classified)?;
    let (snapshot, _) = capture_file::rewrite(
        input,
        io::BufWriter::with_capacity(64 * 1024, snapshot),
        limits,
    )
    .map_err(|error| interrupted_or(control, CliError::classified(error)))?;
    reopen_capture_snapshot(control, snapshot, capture_limits)
}

pub(crate) fn reopen_capture_snapshot(
    control: &crate::invocation::Control,
    snapshot: io::BufWriter<File>,
    capture_limits: OfflineCaptureLimits,
) -> Result<Reader<io::BufReader<File>>, CliError> {
    use core::capture_file;
    let mut snapshot = snapshot
        .into_inner()
        .map_err(|error| CliError::classified(capture_file::Error::from(error.into_error())))?;
    std::io::Seek::rewind(&mut snapshot)
        .map_err(capture_file::Error::from)
        .map_err(CliError::classified)?;
    bounded_reader(
        control,
        io::BufReader::with_capacity(64 * 1024, snapshot),
        capture_limits,
    )
}

fn capture_reader<R: Read + 'static>(
    control: &crate::invocation::Control,
    source: R,
    limits: OfflineCaptureLimits,
) -> Result<Reader<Box<dyn Read>>, CliError> {
    control.check()?;
    let bounds = limits.reader_bounds();
    let source: Box<dyn Read> = Box::new(
        core::capture_file::compression::Input::new(
            source,
            core::capture_file::compression::Limits {
                max_decoded_bytes: bounds.max_decoded_bytes,
                max_encoded_bytes: bounds.max_encoded_bytes,
                ..Default::default()
            },
        )
        .map_err(|error| interrupted_or(control, CliError::classified(error)))?,
    );
    bounded_reader(control, source, limits)
}

fn bounded_reader<R: Read>(
    control: &crate::invocation::Control,
    source: R,
    limits: OfflineCaptureLimits,
) -> Result<Reader<R>, CliError> {
    let bounds = limits.reader_bounds();
    let truncation = if bounds.allow_truncated {
        TruncationPolicy::RecoverTail
    } else {
        TruncationPolicy::FailClosed
    };
    Reader::with_control(
        source,
        ReaderLimits {
            max_size: bounds.max_frame_bytes,
            max_interfaces_per_section: bounds.max_interfaces,
            truncation,
            ..ReaderLimits::default()
        },
        Some(control.io_control()),
    )
    .map_err(CliError::classified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command_options::{CaptureReaderBoundsArgs, OfflineCaptureLimitsArgs};
    use packetcraftr_core::capture_file::{Format, Writer};
    use packetcraftr_core::frame::{Frame, LinkType};
    use std::io::Cursor;
    use std::time::{Duration, UNIX_EPOCH};

    fn limits() -> OfflineCaptureLimits {
        OfflineCaptureLimitsArgs {
            max_frames: 500,
            max_bytes: 1_000_000,
            reader: CaptureReaderBoundsArgs {
                max_encoded_bytes: 1_000_000,
                max_decoded_bytes: 1_000_000,
                max_frame_bytes: 100_000,
                max_interfaces: 16,
                allow_truncated: false,
            },
        }
        .limits()
        .unwrap()
    }

    fn capture(format: Format) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), format, LinkType::ETHERNET).unwrap();
        for index in 0..128 {
            let frame = Frame::new(
                Some(UNIX_EPOCH + Duration::from_secs(index)),
                LinkType::ETHERNET,
                vec![u8::try_from(index).unwrap(); 64],
            )
            .unwrap();
            writer.write_frame(&frame).unwrap();
        }
        writer.into_inner()
    }

    #[test]
    fn staged_readback_preserves_capture_controls() {
        for format in [Format::Pcap, Format::PcapNg] {
            let bytes = capture(format);
            let cancellation = packetcraftr_core::budget::Cancellation::default();
            let control = super::super::source::test_control(None, cancellation.clone());
            let mut source =
                Reader::with_limits(Cursor::new(bytes.clone()), Default::default()).unwrap();
            let mut snapshot =
                snapshot_capture(&control, &mut source, limits(), limits().stream_limits())
                    .unwrap();
            let frames = snapshot.by_ref().collect::<Result<Vec<_>, _>>().unwrap();
            assert_eq!(frames.len(), 128);
            assert_eq!(frames[127].bytes().as_ref(), &[127; 64]);
            snapshot.rewind().unwrap();
            assert_eq!(snapshot.next_frame().unwrap().as_ref(), frames.first());
            cancellation.cancel();
            assert!(matches!(
                snapshot.next_frame(),
                Err(packetcraftr_core::capture_file::Error::Cancelled(_))
            ));
            assert!(snapshot.rewind().is_err());

            let control = super::super::source::test_control(None, Default::default());
            let mut source =
                Reader::with_limits(Cursor::new(bytes.clone()), Default::default()).unwrap();
            assert!(
                snapshot_capture(
                    &control,
                    &mut source,
                    limits(),
                    packetcraftr_core::capture_file::Limits {
                        max_frames: 1,
                        max_bytes: 1_000_000
                    }
                )
                .is_err()
            );
            let mut truncated = bytes;
            truncated.truncate(truncated.len() - 1);
            let mut source =
                Reader::with_limits(Cursor::new(truncated), Default::default()).unwrap();
            assert!(
                snapshot_capture(&control, &mut source, limits(), limits().stream_limits())
                    .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn regular_file_batching_applies_only_to_regular_file_destinations() {
        let regular = tempfile::tempfile().unwrap();
        let (_reader, pipe_writer) = io::pipe().unwrap();
        assert!(fd_is_regular_file(&regular));
        assert!(!fd_is_regular_file(&pipe_writer));
        assert_eq!(
            output_batch_for(true, false, fd_is_regular_file(&regular)),
            OutputBatch::RegularFile
        );
        assert_eq!(
            output_batch_for(true, false, fd_is_regular_file(&pipe_writer)),
            OutputBatch::Stream
        );
        assert_eq!(output_batch_for(false, false, true), OutputBatch::None);
        assert_eq!(output_batch_for(true, true, false), OutputBatch::None);
    }

    #[test]
    fn snapshot_capture_recovers_finite_section_length_pcapng() {
        let mut bytes = capture(Format::PcapNg);
        let section_body_len = i64::try_from(bytes.len() - 28).unwrap();
        bytes[16..24].copy_from_slice(&section_body_len.to_le_bytes());
        bytes.truncate(bytes.len() - 5);

        let recover_limits = OfflineCaptureLimitsArgs {
            max_frames: 500,
            max_bytes: 1_000_000,
            reader: CaptureReaderBoundsArgs {
                max_encoded_bytes: 1_000_000,
                max_decoded_bytes: 1_000_000,
                max_frame_bytes: 100_000,
                max_interfaces: 16,
                allow_truncated: true,
            },
        }
        .limits()
        .unwrap();

        let control = super::super::source::test_control(None, Default::default());
        let mut source = bounded_reader(&control, Cursor::new(bytes), recover_limits).unwrap();
        let mut snapshot = snapshot_capture(
            &control,
            &mut source,
            recover_limits,
            recover_limits.stream_limits(),
        )
        .unwrap();
        assert!(source.truncation_notice().is_some());
        let frames = snapshot.by_ref().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(frames.len(), 127);
        assert_eq!(frames[126].bytes().as_ref(), &[126; 64]);
        assert_eq!(snapshot.truncation_notice(), None);
    }
}
