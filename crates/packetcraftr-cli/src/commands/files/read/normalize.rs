// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{Read, Write};

use packetcraftr_core::capture_file::{self as capture, NormalizeOptions, NormalizeReport, Reader};
use packetcraftr_core::error::BoundaryError;
use packetcraftr_core::frame::Frame;

use crate::command_options::OfflineCaptureLimits;
use crate::errors::CliError;

#[allow(clippy::too_many_arguments)]
pub(super) fn run_selected(
    reader: &mut Reader<impl Read>,
    limits: OfflineCaptureLimits,
    preserve_decryption_secrets: bool,
    injected_secrets: Option<&[u8]>,
    format: capture::Format,
    destination: impl Write,
    keep: impl FnMut(u64, &Frame) -> Result<bool, BoundaryError>,
) -> Result<NormalizeReport, CliError> {
    let options = NormalizeOptions {
        max_size: limits.reader_bounds().max_frame_bytes,
        max_interfaces: limits.reader_bounds().max_interfaces,
        stream_limits: limits.stream_limits(),
        preserve_decryption_secrets,
    };
    let inject =
        injected_secrets.map(|payload| (capture::PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, payload));
    let (_, report) = capture::normalize_with_secrets(
        reader,
        destination,
        format,
        options,
        inject,
        |_, _| Ok(()),
        keep,
    )
    .map_err(CliError::classified)?;
    Ok(report)
}
