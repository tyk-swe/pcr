// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::errors::CliError;
use crate::terminal::{duration_text, format_hex_dump, write_summary_line};

pub(super) fn frame_line(
    frame: &super::output::Frame,
    presentation: crate::invocation::Presentation,
) -> String {
    let header = format!(
        "{}: sent {} bytes via {} (index {}, {}) dlt={}",
        frame.source_index,
        frame.bytes_sent,
        frame.interface.name,
        frame.interface.index,
        frame.link_mode,
        frame.frame.link_type,
    );
    if !presentation.verbose || frame.frame.bytes().is_empty() {
        return header;
    }
    format!("{header}\n{}", format_hex_dump(frame.frame.bytes(), "  "))
}

pub(super) fn render_summary(
    invocation: &crate::invocation::Invocation,
    report: &packetcraftr::replay::Report,
    filtered: bool,
) -> Result<(), CliError> {
    if filtered {
        write_summary_line(
            invocation,
            format_args!(
                "replayed {} of {} frame(s), {} byte(s), scheduled delay {}",
                report.frames_transmitted,
                report.frames_read,
                report.bytes_transmitted,
                duration_text(report.scheduled_duration)
            ),
        )
    } else {
        write_summary_line(
            invocation,
            format_args!(
                "replayed {} frame(s), {} byte(s), scheduled delay {}",
                report.frames_transmitted,
                report.bytes_transmitted,
                duration_text(report.scheduled_duration)
            ),
        )
    }
}
