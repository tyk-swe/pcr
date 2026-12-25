// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use packetcraftr_core as core;
use packetcraftr_core::capture_file as capture;
use packetcraftr_core::filter::{Filter, FrameDecoder};
use packetcraftr_core::registry::Registry;

use crate::command_options::{FrameSelection, OfflineCaptureLimits};
use crate::errors::CliError;
use crate::filtering::{self, Capabilities};
use crate::invocation::Control;

pub(super) enum Decoding {
    Frames {
        frames: FrameDecoder,
        publish_layers: bool,
    },
    Stream {
        filter: Filter,
        registry: Arc<Registry>,
        publish_layers: bool,
    },
}

pub(super) fn prepare_decoding(
    filter: Option<&str>,
    dissect: bool,
    registry: &Arc<Registry>,
    max_frame_bytes: usize,
) -> Result<Option<Decoding>, CliError> {
    let compiled = filter
        .map(|source| filtering::compile(source, registry, Capabilities::stream_capable()))
        .transpose()?;
    match compiled {
        Some(filter) if filter.requirements().stream_index => Ok(Some(Decoding::Stream {
            filter,
            registry: Arc::clone(registry),
            publish_layers: dissect,
        })),
        None if !dissect => Ok(None),
        filter => {
            let frames = FrameDecoder::new(Arc::clone(registry), filter, max_frame_bytes)
                .map_err(CliError::classified)?;
            Ok(Some(Decoding::Frames {
                frames,
                publish_layers: dissect,
            }))
        }
    }
}

pub(super) fn observation_options(
    control: &Control,
    bounds: Option<core::frame::TimeBounds>,
    limits: OfflineCaptureLimits,
) -> core::analysis::Options<'static> {
    core::analysis::Options {
        deadline: control.deadline.clone(),
        time_bounds: bounds,
        cancellation: Some(control.cancellation.clone()),
        limits: core::analysis::Limits {
            max_frames: limits.max_frames(),
            max_bytes: limits.max_bytes(),
            max_frame_bytes: limits.reader_bounds().max_frame_bytes,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Which source frames a run keeps, before any frame is decoded for display.
#[derive(Clone, Copy)]
pub(super) struct Selection<'a> {
    pub(super) bounds: Option<core::frame::TimeBounds>,
    pub(super) frames: &'a FrameSelection,
    pub(super) decoding: Option<&'a Decoding>,
}

impl Selection<'_> {
    /// Position and time selectors only; decoding for `--filter` is separate.
    pub(super) fn keeps(&self, number: u64, frame: &core::frame::Frame) -> bool {
        self.frames.keeps(number)
            && self
                .bounds
                .is_none_or(|bounds| bounds.contains(frame.timestamp))
    }

    pub(super) fn is_unrestricted(&self) -> bool {
        self.decoding.is_none() && self.bounds.is_none() && self.frames.is_unrestricted()
    }

    pub(super) fn matches_frame(
        &self,
        number: u64,
        frame: &core::frame::Frame,
        decoder: Option<&FrameDecoder>,
    ) -> Result<bool, CliError> {
        if !self.keeps(number, frame) {
            return Ok(false);
        }
        let Some(decoder) = decoder else {
            return Ok(true);
        };
        decoder
            .keep(number, frame)
            .map_err(|error| filtering::frame_error(number, error))
    }
}

pub(super) fn account_frame(
    invocation: &crate::invocation::Invocation,
    budget: &mut capture::Budget,
    frame: &core::frame::Frame,
) -> Result<u64, CliError> {
    invocation.check()?;
    budget
        .charge(frame.captured_length())
        .map_err(CliError::classified)?;
    Ok(budget.frames())
}

#[cfg(test)]
mod tests {
    use super::{Decoding, prepare_decoding};
    use crate::command_options::DecodeArgs;

    #[test]
    fn prepare_decoding_keeps_frame_decoder_for_header_filters_and_upgrades_stream_filters() {
        let registry = DecodeArgs::default().registry().unwrap();
        assert!(
            prepare_decoding(None, false, &registry, 65_535)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            prepare_decoding(None, true, &registry, 65_535).unwrap(),
            Some(Decoding::Frames {
                publish_layers: true,
                ..
            })
        ));
        assert!(matches!(
            prepare_decoding(Some("tcp.port == 80"), false, &registry, 65_535).unwrap(),
            Some(Decoding::Frames {
                publish_layers: false,
                ..
            })
        ));
        assert!(matches!(
            prepare_decoding(Some("tcp.port == 80"), true, &registry, 65_535).unwrap(),
            Some(Decoding::Frames {
                publish_layers: true,
                ..
            })
        ));
        assert!(matches!(
            prepare_decoding(Some("tcp.stream == 0"), false, &registry, 65_535).unwrap(),
            Some(Decoding::Stream {
                publish_layers: false,
                ..
            })
        ));
        assert!(matches!(
            prepare_decoding(
                Some("udp.stream == 1 && udp.port == 53"),
                true,
                &registry,
                65_535
            )
            .unwrap(),
            Some(Decoding::Stream {
                publish_layers: true,
                ..
            })
        ));
    }
}
