// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::errors::CliError;
use crate::terminal::{
    WriteError, duration_text, try_write_hex_dump, try_write_stdout_line, write_summary_line,
};

pub(super) fn write_frame_text(
    invocation: &crate::invocation::Invocation,
    frame: &super::output::Frame,
    presentation: crate::invocation::Presentation,
) -> Result<(), WriteError> {
    try_write_stdout_line(
        invocation,
        format_args!(
            "{}: sent {} bytes via {} (index {}, {}) dlt={}",
            frame.source_index,
            frame.bytes_sent,
            frame.interface.name,
            frame.interface.index,
            frame.link_mode,
            frame.frame.link_type,
        ),
    )?;
    if presentation.verbose {
        try_write_hex_dump(invocation, frame.frame.bytes(), "  ")?;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use packetcraftr_core::frame::{Frame as CoreFrame, LinkType};

    use super::*;
    use crate::invocation::{Invocation, Presentation};
    use crate::output::contract::{Command, Format};
    use crate::output::network::{InterfaceId, LinkMode};
    use crate::output::stream::StreamEncoder;

    fn test_invocation() -> Invocation {
        Invocation::new(
            Format::Text,
            StreamEncoder::new(Command::Replay, std::io::sink()).into(),
            None,
            Default::default(),
            None,
        )
        .with_stdout_batch()
    }

    fn test_frame(interface_name: &str, bytes: Vec<u8>) -> super::super::output::Frame {
        let captured = CoreFrame::new(None, LinkType::ETHERNET, bytes)
            .unwrap()
            .try_into()
            .unwrap();
        super::super::output::Frame {
            pass: 1,
            source_index: 1,
            interface: InterfaceId {
                name: interface_name.to_owned(),
                index: 2,
            },
            link_mode: LinkMode::Layer2,
            scheduled_delay: Duration::ZERO,
            bytes_sent: 4,
            frame: captured,
        }
    }

    fn buffered_stdout(invocation: &Invocation) -> String {
        String::from_utf8(invocation.stdout_batch().unwrap().clone()).unwrap()
    }

    #[test]
    fn frame_text_escapes_multiline_interface_names_in_quiet_and_verbose_modes() {
        let frame = test_frame(
            "eth0\nerror: forged\r\n\u{1b}[31m",
            vec![0x45, 0x00, 0x00, 0x1c],
        );

        let quiet = test_invocation();
        write_frame_text(&quiet, &frame, Presentation { verbose: false }).unwrap();
        let quiet_output = buffered_stdout(&quiet);
        let quiet_lines: Vec<&str> = quiet_output.lines().collect();
        assert_eq!(
            quiet_lines,
            vec![
                "1: sent 4 bytes via eth0\\nerror: forged\\r\\n\\u{1b}[31m (index 2, layer2) dlt=1"
            ]
        );

        let verbose = test_invocation();
        write_frame_text(&verbose, &frame, Presentation { verbose: true }).unwrap();
        let verbose_output = buffered_stdout(&verbose);
        let verbose_lines: Vec<&str> = verbose_output.lines().collect();
        assert_eq!(
            verbose_lines,
            vec![
                "1: sent 4 bytes via eth0\\nerror: forged\\r\\n\\u{1b}[31m (index 2, layer2) dlt=1",
                "  0000  45 00 00 1c                                       |E...|",
            ]
        );

        let empty_frame = test_frame("eth0\nforged", Vec::new());
        let verbose_empty = test_invocation();
        write_frame_text(&verbose_empty, &empty_frame, Presentation { verbose: true }).unwrap();
        let empty_output = buffered_stdout(&verbose_empty);
        let empty_lines: Vec<&str> = empty_output.lines().collect();
        assert_eq!(
            empty_lines,
            vec!["1: sent 4 bytes via eth0\\nforged (index 2, layer2) dlt=1"]
        );
    }
}
