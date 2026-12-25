// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::invocation::Invocation;
use packetcraftr_core::error::{Classification, Coordinate};
use std::{
    cell::RefCell,
    io::{self, Write},
    sync::{Arc, Mutex},
};

#[derive(Clone, Default)]
struct Writer {
    bytes: Arc<Mutex<Vec<u8>>>,
    fail: bool,
}

impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut written = self.bytes.lock().unwrap();
        if self.fail && !written.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected pipe failure",
            ));
        }
        let count = if self.fail {
            bytes.len().min(3)
        } else {
            bytes.len()
        };
        written.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn invocation(format: Format, writer: Writer) -> Invocation {
    Invocation::new(
        format,
        StreamEncoder::new(Command::Build, writer),
        None,
        Default::default(),
        None,
    )
}

#[test]
fn generator_cancellation_reports_interrupt() {
    let invocation = invocation(Format::Text, Writer::default());
    invocation.control.cancellation.cancel();
    let error = invocation.control.cancellation.check().unwrap_err();
    let code = generation_exit(&invocation, Err(CliError::classified(error)), |error| {
        assert_eq!(error.classification.code.as_str(), "io.cancelled");
        Ok(())
    });
    assert_eq!(code, ExitCode::from(CANCELLED_EXIT_CODE));
}

#[test]
fn generator_write_failure_precedes_cancellation() {
    let invocation = invocation(Format::Text, Writer::default());
    invocation.control.cancellation.cancel();
    let code = generation_exit(
        &invocation,
        Err(CliError::new(Kind::Io, "cancelled operation")),
        |_| Err(CliError::new(Kind::Io, "stderr closed")),
    );
    assert_eq!(code, ExitCode::from(5));
}

#[test]
fn json_reporting_failure_preserves_diagnostics() {
    let invocation = invocation(Format::Json, Writer::default());
    let error = CliError::from_classification(
        Classification::new(crate::code::PacketTest, Kind::Packet, Some("repair input")),
        "original command failure",
        vec!["original cause".into()],
    )
    .with_context(Some(Coordinate::SourceFrame(9)));
    let code = command_failure_with(
        &invocation,
        Command::Build,
        error,
        |_, envelope| {
            let document = serde_json::to_value(envelope).unwrap();
            assert_eq!(document["error"]["context"]["source_frame"], 9);
            Err(CliError::wrapping(
                Kind::Io,
                "write stdout failed",
                &io::Error::other("closed pipe"),
            ))
        },
        |error| {
            assert!(error.message.contains("original command failure"));
            assert!(error.message.contains("write stdout failed"));
            assert!(error.causes.iter().any(|cause| cause == "original cause"));
            assert!(error.causes.iter().any(|cause| cause == "closed pipe"));
            assert_eq!(error.context(), Some(Coordinate::SourceFrame(9)));
            Ok(())
        },
    );
    assert_eq!(code, ExitCode::from(5));
}

#[test]
fn published_json_errors_prioritize_output_failure() {
    for (cancelled, output_failed, expected) in
        [(false, false, 3), (true, false, 130), (true, true, 5)]
    {
        let invocation = invocation(Format::Json, Writer::default());
        invocation.begin_json().unwrap();
        if cancelled {
            invocation.control.cancellation.cancel();
        }
        let error = if output_failed {
            CliError::from_classification(
                Classification::new(crate::code::IoStdout, Kind::Io, None),
                "write failed",
                Vec::new(),
            )
        } else {
            CliError::new(Kind::Packet, "late failure")
        };
        let reported = RefCell::new(false);
        let code = command_failure_with(
            &invocation,
            Command::Build,
            error,
            |_, _| panic!("must not append another JSON document"),
            |_| {
                *reported.borrow_mut() = true;
                Ok(())
            },
        );
        assert!(*reported.borrow());
        assert_eq!(code, ExitCode::from(expected));
    }
}

#[test]
fn ndjson_cancellation_reports_terminal_or_failure() {
    for fail in [false, true] {
        let writer = Writer {
            fail,
            ..Default::default()
        };
        let invocation = invocation(Format::Ndjson, writer.clone());
        invocation.control.cancellation.cancel();
        let code = command_failure_with(
            &invocation,
            Command::Build,
            CliError::new(Kind::Io, "cancelled operation"),
            |_, _| panic!("NDJSON must not use aggregate JSON"),
            |error| {
                assert!(fail);
                assert!(error.message.contains("cancelled operation"));
                assert!(
                    error
                        .causes
                        .iter()
                        .any(|cause| cause == "injected pipe failure")
                );
                Ok(())
            },
        );
        assert_eq!(code, ExitCode::from(if fail { 5 } else { 130 }));
        assert!(!invocation.output.is_open());
        assert!(!invocation.output.is_complete());
        let before = writer.bytes.lock().unwrap().clone();
        if !fail {
            let document: serde_json::Value = serde_json::from_slice(&before).unwrap();
            assert_eq!(document["event"], "error");
        }
        let later = command_failure_with(
            &invocation,
            Command::Build,
            CliError::new(Kind::Packet, "later failure"),
            |_, _| panic!("closed stream must not use aggregate JSON"),
            |_| Ok(()),
        );
        assert_ne!(later, ExitCode::SUCCESS);
        assert_eq!(*writer.bytes.lock().unwrap(), before);
    }
}

#[test]
fn ndjson_failure_preserves_context_and_cause() {
    let writer = Writer {
        fail: true,
        ..Default::default()
    };
    let invocation = invocation(Format::Ndjson, writer.clone());
    assert!(
        invocation
            .output
            .emit_error(CliError::new(Kind::Packet, "first failure").output_error())
            .is_err()
    );
    invocation.control.cancellation.cancel();
    let error = CliError::from_classification(
        Classification::new(crate::code::PacketTest, Kind::Packet, None),
        "original failure",
        vec!["original cause".into()],
    )
    .with_context(Some(Coordinate::ProbeSequence(4)));
    let before = writer.bytes.lock().unwrap().clone();
    let code = command_failure_with(
        &invocation,
        Command::Build,
        error,
        |_, _| panic!("failed NDJSON must not use aggregate JSON"),
        |error| {
            assert_eq!(error.classification.code.as_str(), "io.stdout");
            assert_eq!(error.context(), Some(Coordinate::ProbeSequence(4)));
            assert_eq!(error.causes, ["original failure", "original cause"]);
            Ok(())
        },
    );
    assert_eq!(code, ExitCode::from(5));
    assert_eq!(*writer.bytes.lock().unwrap(), before);
}

#[test]
fn text_broken_pipe_exits_cleanly_without_stderr() {
    let invocation = invocation(Format::Text, Writer::default());
    let broken_pipe = io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe");

    let code = command_failure_with(
        &invocation,
        Command::Protocols,
        CliError::text_stdout("write stdout failed", &broken_pipe),
        |_, _| panic!("text format must not emit JSON"),
        |_| panic!("broken pipe on text output must not write to stderr"),
    );
    assert_eq!(code, ExitCode::SUCCESS);

    let generated = generation_exit(
        &invocation,
        Err(CliError::text_stdout("write stdout failed", &broken_pipe)),
        |_| panic!("broken pipe on text generator must not write to stderr"),
    );
    assert_eq!(generated, ExitCode::SUCCESS);

    let other_io = io::Error::other("no space left on device");
    let reported = RefCell::new(false);
    let code = command_failure_with(
        &invocation,
        Command::Protocols,
        CliError::text_stdout("write stdout failed", &other_io),
        |_, _| panic!("text format must not emit JSON"),
        |error| {
            assert_eq!(error.classification.code, crate::code::IoStdout);
            *reported.borrow_mut() = true;
            Ok(())
        },
    );
    assert!(*reported.borrow());
    assert_eq!(code, ExitCode::from(5));

    let combined = CliError::text_stdout("write stdout failed", &broken_pipe).with_secondary(
        "output finalization",
        CliError::new(Kind::Io, "capture output finalization was not confirmed"),
    );
    let secondary_reported = RefCell::new(false);
    let code = command_failure_with(
        &invocation,
        Command::Capture,
        combined,
        |_, _| panic!("text format must not emit JSON"),
        |error| {
            assert_eq!(error.classification.code, crate::code::IoRuntime);
            assert!(
                error
                    .message
                    .contains("capture output finalization was not confirmed")
            );
            *secondary_reported.borrow_mut() = true;
            Ok(())
        },
    );
    assert!(*secondary_reported.borrow());
    assert_eq!(code, ExitCode::from(5));

    let generated_combined = CliError::text_stdout("write stdout failed", &broken_pipe)
        .with_secondary(
            "output finalization",
            CliError::new(Kind::Io, "capture output finalization was not confirmed"),
        );
    let generated_reported = RefCell::new(false);
    let generated = generation_exit(&invocation, Err(generated_combined), |error| {
        assert_eq!(error.classification.code, crate::code::IoRuntime);
        *generated_reported.borrow_mut() = true;
        Ok(())
    });
    assert!(*generated_reported.borrow());
    assert_eq!(generated, ExitCode::from(5));

    let cancelled = self::invocation(Format::Text, Writer::default());
    cancelled.control.cancellation.cancel();
    let cancelled_reported = RefCell::new(false);
    let code = command_failure_with(
        &cancelled,
        Command::Protocols,
        CliError::text_stdout("write stdout failed", &broken_pipe),
        |_, _| panic!("text format must not emit JSON"),
        |_| {
            *cancelled_reported.borrow_mut() = true;
            Ok(())
        },
    );
    assert!(*cancelled_reported.borrow());
    assert_eq!(code, ExitCode::from(130));

    let cancelled_generated_reported = RefCell::new(false);
    let generated = generation_exit(
        &cancelled,
        Err(CliError::text_stdout("write stdout failed", &broken_pipe)),
        |_| {
            *cancelled_generated_reported.borrow_mut() = true;
            Ok(())
        },
    );
    assert!(*cancelled_generated_reported.borrow());
    assert_eq!(generated, ExitCode::from(130));
}

#[test]
fn non_text_formats_still_report_broken_pipes() {
    let broken_pipe = io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe");
    for format in [
        Format::Json,
        Format::Ndjson,
        Format::Raw,
        Format::Pcap,
        Format::PcapNg,
    ] {
        let writer = Writer {
            fail: true,
            ..Default::default()
        };
        let invocation = invocation(format, writer);
        if format == Format::Json {
            invocation.begin_json().unwrap();
        }
        let reported = RefCell::new(false);
        let code = command_failure_with(
            &invocation,
            Command::Build,
            CliError::text_stdout("write stdout failed", &broken_pipe),
            |_, _| Err(CliError::stdout("write stdout failed", &broken_pipe)),
            |_| {
                *reported.borrow_mut() = true;
                Ok(())
            },
        );
        assert!(*reported.borrow(), "format {format} must report to stderr");
        assert_eq!(code, ExitCode::from(5), "format {format} must exit 5");
    }
}

#[test]
fn generate_format_check_classifies_unsupported_formats_with_remediation() {
    let entry = Entry {
        group: "network",
        name: "preflight",
        identifier: "preflight",
        category: None,
        formats: &[Format::Text],
    };
    assert!(require_generate_format(entry, Format::Text).is_ok());
    for format in [
        Format::Json,
        Format::Ndjson,
        Format::Csv,
        Format::Hex,
        Format::Raw,
        Format::Pcap,
        Format::PcapNg,
    ] {
        let error = require_generate_format(entry, format).unwrap_err();
        assert_eq!(error.classification.code, crate::code::CliOutputFormat);
        assert_eq!(error.classification.kind, Kind::Usage);
        assert_eq!(error.exit_code(), 2);
        assert!(
            error
                .classification
                .remediation
                .is_some_and(|hint| hint.contains("text")),
            "{format}: {:?}",
            error.classification.remediation
        );
        assert!(error.message.contains("network preflight"));
    }
}
