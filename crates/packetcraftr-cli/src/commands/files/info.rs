// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod arguments;
mod csv;
mod inspect;
pub(in crate::commands) mod output;
mod rendering;

use packetcraftr_core::error::{Code, Kind};

use self::arguments::Args;
use self::inspect::{InspectOptions, inspect_path};
use self::output::{Complete, FileEntry, Report, ScanMode, Summary};
use crate::commands::CommandExit;
use crate::errors::CliError;
use crate::input::is_stdin_path;
use crate::output::contract::{Command, Format, PublishedType};
use crate::output::envelope::Published;
use crate::publication::emit_published;
use crate::terminal::emit_stderr_error;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "infoSuccess",
            command: "info",
            rust_types: &["crate::commands::files::info::output::Report"],
            events: &[],
            example: "examples/documents/output-info-success.json",
        },
        PublishedType {
            definition: "infoFileEvent",
            command: "info",
            rust_types: &["crate::commands::files::info::output::FileEntry"],
            events: &["file"],
            example: "examples/documents/output-info-file-event.json",
        },
        PublishedType {
            definition: "infoComplete",
            command: "info",
            rust_types: &["crate::commands::files::info::output::Complete"],
            events: &["complete"],
            example: "examples/documents/output-info-complete.json",
        },
    ];
    const OFFLINE: bool = true;

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        self.limits.resources(settings);
    }

    fn run(self, invocation: &crate::invocation::Invocation) -> Result<CommandExit, CliError> {
        run(invocation, self)
    }
}

fn is_interrupted(error: &CliError) -> bool {
    matches!(
        error.classification.code,
        Code::IoCancelled | Code::PolicyDurationLimit
    )
}

pub(super) fn run(
    invocation: &crate::invocation::Invocation,
    args: Args,
) -> Result<CommandExit, CliError> {
    let limits = args.limits.limits()?;
    if args
        .paths
        .iter()
        .filter(|path| is_stdin_path(path))
        .take(2)
        .count()
        > 1
    {
        return Err(CliError::new(
            Kind::Usage,
            "info accepts at most one stdin source",
        ));
    }

    let mode = if args.header_only {
        ScanMode::HeaderOnly
    } else {
        ScanMode::Full
    };
    let options = InspectOptions {
        header_only: args.header_only,
        no_hash: args.no_hash,
        limits,
    };
    let multi_file = args.paths.len() > 1;
    let format = invocation.format;

    if format == Format::Csv {
        csv::write_header(mode)?;
    }

    let mut entries = if format == Format::Json {
        Vec::with_capacity(args.paths.len())
    } else {
        Vec::new()
    };
    let mut files_succeeded = 0_usize;
    let mut files_failed = 0_usize;
    let mut first_failure_exit: Option<u8> = None;
    let mut printed_text_entry = false;

    for path in &args.paths {
        match inspect_path(&invocation.control, path, &options) {
            Ok(entry) => {
                files_succeeded += 1;
                match format {
                    Format::Text => {
                        rendering::render_entry(invocation, &entry, !printed_text_entry)?;
                        printed_text_entry = true;
                    }
                    Format::Json => entries.push(entry),
                    Format::Ndjson => {
                        invocation
                            .output
                            .emit_published(Published::new(entry, Vec::new()))?;
                    }
                    Format::Csv => csv::write_entry(mode, &entry)?,
                    other => other.unreachable(),
                }
            }
            Err(error) => {
                if !multi_file || is_interrupted(&error) {
                    return Err(error.with_input(path.display()));
                }
                files_failed += 1;
                first_failure_exit.get_or_insert_with(|| error.exit_code());
                let contextual = error.with_input(path.display());
                let entry =
                    FileEntry::failed(path.display().to_string(), contextual.output_error());
                match format {
                    Format::Text => emit_stderr_error(&contextual)?,
                    Format::Json => entries.push(entry),
                    Format::Ndjson => {
                        invocation
                            .output
                            .emit_published(Published::new(entry, Vec::new()))?;
                    }
                    Format::Csv => {
                        csv::write_entry(mode, &entry)?;
                        emit_stderr_error(&contextual)?;
                    }
                    other => other.unreachable(),
                }
            }
        }
    }

    let files_total = args.paths.len();
    match format {
        Format::Json => {
            let report = Report {
                mode,
                files: entries,
                summary: Summary {
                    files_total,
                    files_succeeded,
                    files_failed,
                },
            };
            emit_published(
                invocation,
                Command::Info,
                Published::new(report, Vec::new()),
            )?;
        }
        Format::Ndjson => {
            let complete = Complete {
                mode,
                files_total,
                files_succeeded,
                files_failed,
            };
            invocation
                .output
                .complete_published(Published::new(complete, Vec::new()))?;
        }
        Format::Text | Format::Csv => {}
        other => other.unreachable(),
    }

    Ok(match first_failure_exit {
        Some(code) => CommandExit::status(code),
        None => CommandExit::SUCCESS,
    })
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;
    use std::time::Duration;

    use packetcraftr_core::budget::Cancellation;
    use packetcraftr_core::capture_file::{
        DEFAULT_MAX_INTERFACES_PER_SECTION, DEFAULT_MAX_STREAM_BYTES, DEFAULT_MAX_STREAM_FRAMES,
    };
    use packetcraftr_core::error::Code;
    use packetcraftr_core::frame::DEFAULT_MAX_SIZE;

    use super::arguments::Args;
    use super::inspect::{InspectOptions, MAX_RETAINED_SECTIONS, inspect_path};
    use super::run;
    use crate::command_options::{CaptureReaderBoundsArgs, OfflineCaptureLimitsArgs};
    use crate::invocation::{Invocation, StreamEncoder};
    use crate::output::contract::{Command, Format};

    fn default_limits() -> OfflineCaptureLimitsArgs {
        OfflineCaptureLimitsArgs {
            max_frames: DEFAULT_MAX_STREAM_FRAMES,
            max_bytes: DEFAULT_MAX_STREAM_BYTES,
            reader: CaptureReaderBoundsArgs {
                max_encoded_bytes: DEFAULT_MAX_STREAM_BYTES,
                max_decoded_bytes: DEFAULT_MAX_STREAM_BYTES,
                max_frame_bytes: DEFAULT_MAX_SIZE,
                max_interfaces: DEFAULT_MAX_INTERFACES_PER_SECTION,
            },
        }
    }

    fn build_alternating_sections_pcapng(total_sections: usize) -> Vec<u8> {
        let mut shb = Vec::with_capacity(28);
        shb.extend_from_slice(&0x0a0d_0d0a_u32.to_le_bytes());
        shb.extend_from_slice(&28_u32.to_le_bytes());
        shb.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
        shb.extend_from_slice(&1_u16.to_le_bytes());
        shb.extend_from_slice(&0_u16.to_le_bytes());
        shb.extend_from_slice(&(-1_i64).to_le_bytes());
        shb.extend_from_slice(&28_u32.to_le_bytes());

        let mut idb = Vec::with_capacity(20);
        idb.extend_from_slice(&0x0000_0001_u32.to_le_bytes());
        idb.extend_from_slice(&20_u32.to_le_bytes());
        idb.extend_from_slice(&1_u16.to_le_bytes());
        idb.extend_from_slice(&0_u16.to_le_bytes());
        idb.extend_from_slice(&65_535_u32.to_le_bytes());
        idb.extend_from_slice(&20_u32.to_le_bytes());

        let mut epb = Vec::with_capacity(36);
        epb.extend_from_slice(&0x0000_0006_u32.to_le_bytes());
        epb.extend_from_slice(&36_u32.to_le_bytes());
        epb.extend_from_slice(&0_u32.to_le_bytes());
        epb.extend_from_slice(&0_u32.to_le_bytes());
        epb.extend_from_slice(&1_000_000_u32.to_le_bytes());
        epb.extend_from_slice(&4_u32.to_le_bytes());
        epb.extend_from_slice(&4_u32.to_le_bytes());
        epb.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        epb.extend_from_slice(&36_u32.to_le_bytes());

        let mut bytes = Vec::with_capacity(total_sections * 28 + 112);
        for index in 0..total_sections {
            bytes.extend_from_slice(&shb);
            if index % 2_048 == 0 {
                bytes.extend_from_slice(&idb);
                bytes.extend_from_slice(&epb);
            }
        }
        bytes
    }

    #[test]
    fn multi_file_scan_aborts_when_deadline_expires() {
        let capture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/captures/dns-response.pcap");
        let invocation = Invocation::new(
            Format::Json,
            StreamEncoder::new(Command::Info, io::sink()),
            Some(Duration::ZERO),
            Cancellation::default(),
            None,
        );
        let args = Args {
            paths: vec![capture.clone(), capture],
            header_only: false,
            no_hash: true,
            limits: default_limits(),
        };

        let Err(error) = run(&invocation, args) else {
            panic!("expected deadline expiration to abort multi-file scan");
        };
        assert_eq!(error.classification.code, Code::PolicyDurationLimit);
    }

    #[test]
    fn full_scan_bounds_accumulated_pcapng_sections() {
        let dir = tempfile::tempdir().unwrap();
        let at_limit_path = dir.path().join("at-section-limit.pcapng");
        let over_limit_path = dir.path().join("over-section-limit.pcapng");
        let at_limit_bytes = build_alternating_sections_pcapng(MAX_RETAINED_SECTIONS);
        let mut over_limit_bytes = at_limit_bytes.clone();
        over_limit_bytes.extend_from_slice(&at_limit_bytes[..28]);
        std::fs::write(&at_limit_path, &at_limit_bytes).unwrap();
        std::fs::write(&over_limit_path, &over_limit_bytes).unwrap();

        let limits = default_limits().limits().unwrap();
        let invocation = Invocation::new(
            Format::Text,
            StreamEncoder::new(Command::Info, io::sink()),
            None,
            Cancellation::default(),
            None,
        );

        let at_limit_entry = inspect_path(
            &invocation.control,
            &at_limit_path,
            &InspectOptions {
                header_only: false,
                no_hash: true,
                limits,
            },
        )
        .unwrap();
        assert_eq!(at_limit_entry.sections.len(), MAX_RETAINED_SECTIONS);
        assert_eq!(at_limit_entry.packets, Some(2));

        let Err(error) = run(
            &invocation,
            Args {
                paths: vec![over_limit_path.clone()],
                header_only: false,
                no_hash: true,
                limits: default_limits(),
            },
        ) else {
            panic!("expected section accumulation limit error");
        };
        assert_eq!(error.classification.code, Code::PolicyCaptureStreamLimit);
        assert_eq!(error.exit_code(), 6);

        let header_only_entry = inspect_path(
            &invocation.control,
            &over_limit_path,
            &InspectOptions {
                header_only: true,
                no_hash: true,
                limits,
            },
        )
        .unwrap();
        assert_eq!(header_only_entry.sections.len(), 1);
    }
}
