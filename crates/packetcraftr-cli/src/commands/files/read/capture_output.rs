// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, BufWriter, Read, Seek, Write};
use std::sync::Arc;

use packetcraftr_core as core;
use packetcraftr_core::capture_file as capture;
use packetcraftr_core::capture_file::Reader;
use packetcraftr_core::error::Classification;
use packetcraftr_core::error::Kind;
use packetcraftr_core::filter::{Filter, FrameDecoder};
use packetcraftr_core::registry::Registry;

use super::selection::{Decoding, Selection, observation_options};
use crate::capture_output::finish_compressed_output;
use crate::command_options::{Compression, OfflineCaptureLimits};
use crate::errors::CliError;
use crate::filtering;
use crate::invocation::Control;
use crate::output::contract::Format;

const PUBLICATION_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub(super) enum CaptureOutput {
    Verbatim(capture::Format),
    Normalized(capture::Format),
}

impl CaptureOutput {
    pub(super) fn resolve(normalize: bool, format: Format) -> Result<Option<Self>, CliError> {
        let format = match format {
            Format::Pcap => capture::Format::Pcap,
            Format::PcapNg => capture::Format::PcapNg,
            _ if normalize => {
                return Err(CliError::from_classification(
                    Classification::new(
                        crate::code::CliCaptureNormalizeFormat,
                        Kind::Usage,
                        Some("use --normalize with --output pcapng or --output pcap"),
                    ),
                    "--normalize requires PCAP or PCAPNG output",
                    Vec::new(),
                ));
            }
            _ => return Ok(None),
        };
        Ok(Some(if normalize {
            Self::Normalized(format)
        } else {
            Self::Verbatim(format)
        }))
    }

    pub(super) fn validate_input(self, input: capture::Format) -> Result<(), CliError> {
        match self {
            Self::Verbatim(output) => validate_rewrite_format(input, output),
            Self::Normalized(_) => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn write_stdout(
        self,
        reader: &mut Reader<impl Read>,
        limits: OfflineCaptureLimits,
        selection: Selection<'_>,
        preserve_secrets: bool,
        injected_secrets: Option<&[u8]>,
        compression: Compression,
        mut destination: impl Write,
        control: &Control,
    ) -> Result<(), CliError> {
        if matches!(self, Self::Verbatim(_))
            && selection.is_unrestricted()
            && injected_secrets.is_none()
        {
            let mut output = compression.writer(destination)?;
            let result = self.write(
                reader,
                limits,
                selection,
                preserve_secrets,
                injected_secrets,
                &mut output,
                control,
            );
            return finish_compressed_output(result, output);
        }

        let io_error = |error| CliError::classified(capture::Error::from(error));
        let mut staged = tempfile::tempfile().map_err(io_error)?;
        let mut output = compression.writer(BufWriter::with_capacity(
            PUBLICATION_CHUNK_BYTES,
            &mut staged,
        ))?;
        let result = self.write(
            reader,
            limits,
            selection,
            preserve_secrets,
            injected_secrets,
            &mut output,
            control,
        );
        finish_compressed_output(result, output)?;
        staged.rewind().map_err(io_error)?;
        publish_staged(&mut staged, &mut destination, control)
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        self,
        reader: &mut Reader<impl Read>,
        limits: OfflineCaptureLimits,
        selection: Selection<'_>,
        preserve_secrets: bool,
        injected_secrets: Option<&[u8]>,
        destination: &mut impl Write,
        control: &Control,
    ) -> Result<(), CliError> {
        let decoder = match selection.decoding {
            Some(Decoding::Stream {
                filter, registry, ..
            }) => {
                return self.write_stream_selected(
                    reader,
                    limits,
                    selection,
                    (filter, registry),
                    preserve_secrets,
                    injected_secrets,
                    destination,
                    control,
                );
            }
            Some(Decoding::Frames { frames, .. }) => Some(frames),
            None => None,
        };
        match self {
            Self::Verbatim(_) => rewrite_capture(
                reader,
                limits.stream_limits(),
                selection,
                decoder,
                injected_secrets,
                destination,
            ),
            Self::Normalized(format) => super::normalize::run_selected(
                reader,
                limits,
                preserve_secrets,
                injected_secrets,
                format,
                destination,
                |number, frame| {
                    selection
                        .matches_frame(number, frame, decoder)
                        .map_err(CliError::into_boundary_error)
                },
            )
            .map(drop),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_stream_selected(
        self,
        reader: &mut Reader<impl Read>,
        limits: OfflineCaptureLimits,
        selection: Selection<'_>,
        (filter, registry): (&Filter, &Arc<Registry>),
        preserve_secrets: bool,
        injected_secrets: Option<&[u8]>,
        destination: &mut impl Write,
        control: &Control,
    ) -> Result<(), CliError> {
        let mut snapshot =
            crate::input::snapshot_capture(control, reader, limits, limits.stream_limits())?;
        let selected_frames =
            collect_stream_frames(&mut snapshot, limits, selection, filter, registry, control)?;
        snapshot.rewind().map_err(CliError::classified)?;
        let inject =
            injected_secrets.map(|payload| (capture::PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, payload));
        match self {
            Self::Verbatim(_) => capture::select_with_secrets(
                &mut snapshot,
                destination,
                limits.stream_limits(),
                inject,
                |_, _| Ok(()),
                |number, _| Ok(selected_frames.contains(number)),
            )
            .map(|_| ())
            .map_err(CliError::classified),
            Self::Normalized(format) => super::normalize::run_selected(
                &mut snapshot,
                limits,
                preserve_secrets,
                injected_secrets,
                format,
                destination,
                |number, _| Ok(selected_frames.contains(number)),
            )
            .map(drop),
        }
    }
}

/// One bit per source frame, so the index stays far smaller than the staged capture.
#[derive(Default)]
struct FrameMask(Vec<u64>);

impl FrameMask {
    fn slot(number: u64) -> (usize, u64) {
        let word = usize::try_from(number / u64::from(u64::BITS)).unwrap_or(usize::MAX);
        (word, 1 << (number % u64::from(u64::BITS)))
    }

    fn insert(&mut self, number: u64) {
        let (word, bit) = Self::slot(number);
        if self.0.len() <= word {
            self.0.resize(word + 1, 0);
        }
        self.0[word] |= bit;
    }

    fn contains(&self, number: u64) -> bool {
        let (word, bit) = Self::slot(number);
        self.0.get(word).is_some_and(|bits| bits & bit != 0)
    }
}

fn collect_stream_frames(
    reader: &mut Reader<impl Read>,
    limits: OfflineCaptureLimits,
    selection: Selection<'_>,
    filter: &Filter,
    registry: &Arc<Registry>,
    control: &Control,
) -> Result<FrameMask, CliError> {
    let options = observation_options(control, selection.bounds, limits);
    let mut selected_frames = FrameMask::default();
    core::analysis::run_observations(reader, Arc::clone(registry), &options, |record| {
        if !selection.frames.keeps(record.number) {
            return Ok(());
        }
        let context = record.physical_context();
        if filter
            .matches(&context)
            .map_err(|source| filtering::frame_error(record.number, source).into_boundary_error())?
        {
            selected_frames.insert(record.number);
        }
        Ok(())
    })
    .map_err(CliError::classified)?;
    Ok(selected_frames)
}

fn publish_staged(
    staged: &mut impl Read,
    destination: &mut impl Write,
    control: &Control,
) -> Result<(), CliError> {
    let io_error = |error| CliError::classified(capture::Error::from(error));
    let mut buffer = [0; PUBLICATION_CHUNK_BYTES];
    loop {
        control.check()?;
        let bytes = match staged.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result.map_err(io_error)?,
        };
        control.check()?;
        if bytes == 0 {
            return destination.flush().map_err(io_error);
        }
        destination.write_all(&buffer[..bytes]).map_err(io_error)?;
    }
}

/// Checked before stdout is wrapped, so a rejected conversion writes no compressed container.
fn validate_rewrite_format(
    input: capture::Format,
    output: capture::Format,
) -> Result<(), CliError> {
    if output != input {
        return Err(CliError::from_classification(
            Classification::new(
                crate::code::CliCaptureRewriteFormat,
                Kind::Usage,
                Some(
                    "pass --normalize to convert between capture formats, or select the capture output format matching the input capture",
                ),
            ),
            format!(
                "capture rewriting cannot convert {input} input to {output} without normalization"
            ),
            Vec::new(),
        ));
    }
    Ok(())
}

fn rewrite_capture(
    reader: &mut Reader<impl Read>,
    limits: capture::Limits,
    selection: Selection<'_>,
    decoder: Option<&FrameDecoder>,
    injected_secrets: Option<&[u8]>,
    destination: &mut impl Write,
) -> Result<(), CliError> {
    let inject =
        injected_secrets.map(|payload| (capture::PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, payload));
    if selection.is_unrestricted() {
        return capture::rewrite_with_secrets(reader, destination, limits, inject, |_, _| Ok(()))
            .map(|_| ())
            .map_err(CliError::classified);
    }
    capture::select_with_secrets(
        reader,
        destination,
        limits,
        inject,
        |_, _| Ok(()),
        |number, frame| {
            selection
                .matches_frame(number, frame, decoder)
                .map_err(CliError::into_boundary_error)
        },
    )
    .map(|_| ())
    .map_err(CliError::classified)
}

#[cfg(test)]
mod tests {
    use super::{Control, PUBLICATION_CHUNK_BYTES, publish_staged};
    use packetcraftr_core::budget::Cancellation;
    use std::io::{self, Write};

    struct CancelOnWrite {
        cancellation: Cancellation,
        bytes: usize,
    }

    impl Write for CancelOnWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes += bytes.len();
            self.cancellation.cancel();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            panic!("cancelled publication called flush");
        }
    }

    #[test]
    fn staged_capture_stops_publication_after_cancellation() {
        let cancellation = Cancellation::default();
        let control = Control::new(None, cancellation.clone());
        let mut writer = CancelOnWrite {
            cancellation,
            bytes: 0,
        };
        let staged = vec![0; PUBLICATION_CHUNK_BYTES + 1];

        let error = publish_staged(&mut staged.as_slice(), &mut writer, &control).unwrap_err();

        assert_eq!(
            error.classification.code,
            packetcraftr_core::error::Code::IoCancelled
        );
        assert_eq!(writer.bytes, PUBLICATION_CHUNK_BYTES);
    }
}
