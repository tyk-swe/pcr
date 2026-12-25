// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, Cursor, Read};
use std::time::{Duration, UNIX_EPOCH};

use super::Reader;
use crate::capture_file::{Error, Format, ReaderLimits, Writer, compression};
use crate::frame::{Frame, LinkType};

fn frame(seconds: u64, nanoseconds: u32, fill: u8, length: usize) -> Frame {
    Frame::new(
        Some(UNIX_EPOCH + Duration::new(seconds, nanoseconds)),
        LinkType::ETHERNET,
        vec![fill; length],
    )
    .unwrap()
}

fn capture(format: Format, frames: &[Frame]) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new(), format, LinkType::ETHERNET).unwrap();
    for frame in frames {
        writer.write_frame(frame).unwrap();
    }
    writer.into_inner()
}

struct FailOnce(Option<io::ErrorKind>);

impl Read for FailOnce {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.0.take().map_or(Ok(0), |kind| Err(kind.into()))
    }
}

#[test]
fn empty_captures_yield_zero_frames() {
    for format in [Format::Pcap, Format::PcapNg] {
        let mut reader =
            Reader::with_limits(Cursor::new(capture(format, &[])), Default::default()).unwrap();
        assert_eq!(reader.format(), format);
        assert_eq!(reader.next_frame().unwrap(), None);
        assert_eq!(reader.next_frame().unwrap(), None);
        assert_eq!(reader.interfaces().len(), 1);
        assert_eq!(reader.interfaces()[0].link_type, LinkType::ETHERNET);
    }
}

#[test]
fn capture_inputs_retry_interrupted_reads() {
    use std::io::Write;

    let expected = frame(1_700_001_000, 123_456_789, 0x11, 32);
    let bytes = capture(Format::Pcap, std::slice::from_ref(&expected));
    for format in [
        compression::Format::None,
        compression::Format::Gzip,
        compression::Format::Zstd,
    ] {
        let mut output = compression::Output::new(Vec::new(), format).unwrap();
        output.write_all(&bytes).unwrap();
        let encoded = output.finish().unwrap();
        let limits = compression::Limits {
            max_encoded_bytes: encoded.len() as u64,
            ..compression::Limits::default()
        };

        for offset in [4, encoded.len()] {
            let (before, after) = encoded.split_at(offset);
            let source = before
                .chain(FailOnce(Some(io::ErrorKind::Interrupted)))
                .chain(after);
            let input = compression::Input::new(source, limits).unwrap();
            let mut reader = Reader::with_limits(input, ReaderLimits::default()).unwrap();

            assert_eq!(reader.next_frame().unwrap().as_ref(), Some(&expected));
            assert_eq!(reader.next_frame().unwrap(), None);
        }
    }
}

#[test]
fn capture_inputs_report_other_read_errors() {
    let bytes = capture(Format::Pcap, &[]);
    let (magic, header) = bytes.split_at(4);
    let source = magic
        .chain(FailOnce(Some(io::ErrorKind::PermissionDenied)))
        .chain(header);
    let input = compression::Input::new(source, compression::Limits::default()).unwrap();

    assert!(matches!(
        Reader::with_limits(input, ReaderLimits::default()),
        Err(Error::Io(_))
    ));
}

#[test]
fn truncation_errors_after_complete_frames() {
    let complete = frame(1_700_001_000, 123_456_789, 0x11, 32);
    let cut_short = frame(1_700_001_001, 987_654_321, 0x22, 32);
    let mut bytes = capture(Format::Pcap, &[complete.clone(), cut_short]);
    bytes.truncate(bytes.len() - 1);

    let mut reader = Reader::with_limits(Cursor::new(bytes), Default::default()).unwrap();
    assert_eq!(reader.next_frame().unwrap(), Some(complete));
    assert!(matches!(reader.next_frame(), Err(Error::Truncated { .. })));
    assert_eq!(reader.next_frame().unwrap(), None);
}

#[test]
fn corrupt_inputs_yield_no_frames() {
    assert!(matches!(
        Reader::with_limits(Cursor::new(Vec::new()), Default::default()),
        Err(Error::EmptyInput)
    ));

    let mut garbage = b"NOPE".to_vec();
    garbage.extend_from_slice(&[0; 20]);
    assert!(matches!(
        Reader::with_limits(Cursor::new(garbage), Default::default()),
        Err(Error::UnrecognizedFormat { magic }) if magic == *b"NOPE"
    ));

    let header = capture(Format::Pcap, &[]);
    assert!(matches!(
        Reader::with_limits(Cursor::new(header[..10].to_vec()), Default::default()),
        Err(Error::Truncated { .. })
    ));

    let written = frame(1_700_001_100, 123_456_789, 0x33, 40);
    let mut bytes = capture(Format::PcapNg, &[written]);
    let footer = bytes.len() - 4;
    bytes[footer] ^= 0x01;
    let mut reader = Reader::with_limits(Cursor::new(bytes), Default::default()).unwrap();
    assert!(matches!(
        reader.next_frame(),
        Err(Error::BlockLengthMismatch { .. })
    ));
    assert_eq!(reader.next_frame().unwrap(), None);
}

#[test]
fn reader_limits_enforce_exact_boundaries() {
    let written = frame(1_700_001_200, 123_456_789, 0x44, 48);
    let bytes = capture(Format::Pcap, std::slice::from_ref(&written));
    let limit = written.bytes().len();

    let at_limit = ReaderLimits {
        max_size: limit,
        ..ReaderLimits::default()
    };
    let mut reader = Reader::with_limits(Cursor::new(bytes.clone()), at_limit).unwrap();
    assert_eq!(reader.next_frame().unwrap(), Some(written));

    let below_packet = ReaderLimits {
        max_size: limit - 1,
        ..ReaderLimits::default()
    };
    let mut reader = Reader::with_limits(Cursor::new(bytes), below_packet).unwrap();
    assert!(matches!(
        reader.next_frame(),
        Err(Error::SizeLimitExceeded { declared, limit: rejected, .. })
            if declared == limit as u64 && rejected == limit - 1
    ));

    let no_interfaces = ReaderLimits {
        max_total_interfaces: 0,
        ..ReaderLimits::default()
    };
    assert!(matches!(
        Reader::with_limits(Cursor::new(capture(Format::Pcap, &[])), no_interfaces),
        Err(Error::TotalInterfaceLimit { limit: 0 })
    ));
    let one_interface = ReaderLimits {
        max_total_interfaces: 1,
        ..ReaderLimits::default()
    };
    assert!(Reader::with_limits(Cursor::new(capture(Format::Pcap, &[])), one_interface).is_ok());
}

#[test]
fn buffered_readback_preserves_semantics() {
    use std::cell::Cell;
    use std::io::{BufReader, Read, Seek, SeekFrom};
    use std::rc::Rc;

    struct Counted {
        input: Cursor<Vec<u8>>,
        reads: Rc<Cell<usize>>,
    }

    impl Read for Counted {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.reads.set(self.reads.get() + 1);
            self.input.read(buffer)
        }
    }

    impl Seek for Counted {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            self.input.seek(position)
        }
    }

    for format in [Format::Pcap, Format::PcapNg] {
        let frames = (0..1000)
            .map(|index| frame(index, 0, u8::try_from(index % 256).unwrap(), 64))
            .collect::<Vec<_>>();
        let bytes = capture(format, &frames);
        let direct_reads = Rc::new(Cell::new(0));
        let buffered_reads = Rc::new(Cell::new(0));
        let counted = |reads: Rc<Cell<usize>>, input: Vec<u8>| Counted {
            input: Cursor::new(input),
            reads,
        };
        let mut direct = Reader::with_limits(
            counted(Rc::clone(&direct_reads), bytes.clone()),
            Default::default(),
        )
        .unwrap();
        let mut buffered = Reader::with_limits(
            BufReader::with_capacity(
                64 * 1024,
                counted(Rc::clone(&buffered_reads), bytes.clone()),
            ),
            Default::default(),
        )
        .unwrap();
        for expected in &frames {
            let direct_frame = direct.next_frame().unwrap().unwrap();
            assert_eq!(direct_frame.bytes(), expected.bytes());
            assert_eq!(buffered.next_frame().unwrap(), Some(direct_frame));
        }
        assert_eq!(direct.next_frame().unwrap(), None);
        assert_eq!(buffered.next_frame().unwrap(), None);
        assert!(buffered_reads.get() * 10 < direct_reads.get());
        direct.rewind().unwrap();
        buffered.rewind().unwrap();
        assert_eq!(buffered.next_frame().unwrap(), direct.next_frame().unwrap());

        let mut truncated = bytes;
        truncated.truncate(truncated.len() - 1);
        let mut direct =
            Reader::with_limits(Cursor::new(truncated.clone()), Default::default()).unwrap();
        let mut buffered =
            Reader::with_limits(BufReader::new(Cursor::new(truncated)), Default::default())
                .unwrap();
        for _ in 0..frames.len() - 1 {
            assert_eq!(direct.next_frame().unwrap(), buffered.next_frame().unwrap());
        }
        assert_eq!(
            direct.next_frame().unwrap_err().to_string(),
            buffered.next_frame().unwrap_err().to_string()
        );

        let cancellation = crate::budget::Cancellation::default();
        let mut reader = Reader::with_limits(
            BufReader::new(Cursor::new(capture(format, &frames))),
            Default::default(),
        )
        .unwrap()
        .with_cancellation(cancellation.clone());
        assert!(reader.next_frame().unwrap().is_some());
        cancellation.cancel();
        assert!(matches!(reader.next_frame(), Err(Error::Cancelled(_))));
        assert!(matches!(reader.rewind(), Err(Error::Cancelled(_))));
    }
}

struct InterruptingInput<F: FnMut()> {
    input: Cursor<Vec<u8>>,
    interrupt: F,
    fail: bool,
}

impl<F: FnMut()> std::io::Read for InterruptingInput<F> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        (self.interrupt)();
        if self.fail {
            return Err(std::io::Error::other("input failed"));
        }
        std::io::Read::read(&mut self.input, output)
    }
}

impl<F: FnMut()> std::io::Seek for InterruptingInput<F> {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        std::io::Seek::seek(&mut self.input, position)
    }
}

#[test]
fn header_control_precedes_input_and_header_failures() {
    use crate::budget::{Cancellation, Deadline};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    for format in [Format::Pcap, Format::PcapNg] {
        let cancellation = Cancellation::default();
        cancellation.cancel();
        let input = InterruptingInput {
            input: Cursor::new(capture(format, &[])),
            interrupt: || panic!("cancelled construction read input"),
            fail: false,
        };
        let control = Arc::new(Deadline::new(Duration::MAX).with_cancellation(Some(cancellation)));
        assert!(matches!(
            Reader::with_control(input, ReaderLimits::default(), Some(control)),
            Err(Error::Cancelled(_))
        ));
        for fail in [false, true] {
            for bytes in [capture(format, &[]), vec![0; 4]] {
                let cancellation = Cancellation::default();
                let control = Arc::new(
                    Deadline::new(Duration::MAX).with_cancellation(Some(cancellation.clone())),
                );
                let input = InterruptingInput {
                    input: Cursor::new(bytes.clone()),
                    interrupt: || cancellation.cancel(),
                    fail,
                };
                assert!(matches!(
                    Reader::with_control(input, ReaderLimits::default(), Some(control)),
                    Err(Error::Cancelled(_))
                ));

                let elapsed = Arc::new(AtomicU64::new(0));
                let now = elapsed.clone();
                let start = Instant::now();
                let control = Arc::new(Deadline::with_time_source(
                    Duration::from_secs(1),
                    move || start + Duration::from_secs(now.load(Ordering::Relaxed)),
                ));
                let input = InterruptingInput {
                    input: Cursor::new(bytes),
                    interrupt: || elapsed.store(2, Ordering::Relaxed),
                    fail,
                };
                assert!(matches!(
                    Reader::with_control(input, ReaderLimits::default(), Some(control)),
                    Err(Error::DurationLimit { .. })
                ));
            }
        }
    }
}

#[test]
fn rewind_preserves_independent_cancellation_and_stays_terminal_on_failure() {
    use crate::budget::Cancellation;
    use std::cell::Cell;

    for format in [Format::Pcap, Format::PcapNg] {
        let cancellation = Cancellation::default();
        let interrupt = Cell::new(false);
        let input = InterruptingInput {
            input: Cursor::new(capture(format, &[frame(0, 0, 1, 60)])),
            interrupt: || {
                if interrupt.get() {
                    cancellation.cancel();
                }
            },
            fail: false,
        };
        let mut reader = Reader::with_limits(input, ReaderLimits::default())
            .unwrap()
            .with_cancellation(cancellation.clone());
        interrupt.set(true);
        reader.get_mut().fail = true;
        assert!(matches!(reader.rewind(), Err(Error::Cancelled(_))));
        assert!(reader.next_record().unwrap().is_none());
    }
}

#[test]
fn selection_checks_metadata_runs_after_skipping_packets() {
    use crate::capture_file::{Limits, select};

    let first = capture(Format::PcapNg, &[frame(1, 0, 1, 32)]);
    let second = capture(Format::PcapNg, &[frame(2, 0, 2, 32)]);
    let bytes = [first, second].concat();
    let mut input = Reader::with_limits(bytes.as_slice(), ReaderLimits::default()).unwrap();
    let first_interface = input.next_record().unwrap().unwrap().raw_bytes().len();
    input.next_record().unwrap().unwrap();
    let second_section = input.next_record().unwrap().unwrap().raw_bytes().len();
    let second_interface = input.next_record().unwrap().unwrap().raw_bytes().len();
    let input_run = second_section + second_interface;

    for limits in [
        ReaderLimits {
            max_metadata_blocks_per_frame: 2,
            ..Default::default()
        },
        ReaderLimits {
            max_metadata_bytes_per_frame: input_run,
            ..Default::default()
        },
    ] {
        let mut input = Reader::with_limits(bytes.as_slice(), limits).unwrap();
        let (full, report) =
            select(&mut input, Vec::new(), Limits::default(), |_, _| Ok(true)).unwrap();
        assert_eq!(report.frames_selected, 2);
        let mut copied = Reader::with_limits(full.as_slice(), limits).unwrap();
        assert!(copied.next_frame().unwrap().is_some());
        assert!(copied.next_frame().unwrap().is_some());
        assert!(copied.next_frame().unwrap().is_none());

        let mut input = Reader::with_limits(bytes.as_slice(), limits).unwrap();
        let error = select(&mut input, Vec::new(), Limits::default(), |number, _| {
            Ok(number == 2)
        })
        .unwrap_err();
        match error {
            Error::MetadataBlockLimit { limit } => {
                assert_eq!(limit, limits.max_metadata_blocks_per_frame);
            }
            Error::MetadataByteLimit { limit } => {
                assert_eq!(limit, limits.max_metadata_bytes_per_frame);
            }
            other => panic!("unexpected selection error {other}"),
        }
    }

    let limits = ReaderLimits {
        max_metadata_blocks_per_frame: 3,
        max_metadata_bytes_per_frame: first_interface + input_run,
        ..Default::default()
    };
    let mut input = Reader::with_limits(bytes.as_slice(), limits).unwrap();
    let (subset, report) = select(&mut input, Vec::new(), Limits::default(), |number, _| {
        Ok(number == 2)
    })
    .unwrap();
    let mut copied = Reader::with_limits(subset.as_slice(), limits).unwrap();
    assert_eq!(report.metadata_records, 3);
    assert_eq!(
        copied.next_frame().unwrap().unwrap().bytes().as_ref(),
        &[2; 32]
    );
    assert!(copied.next_frame().unwrap().is_none());
}

#[test]
fn recover_tail_handles_mid_header_and_mid_payload_eof_for_pcap_and_pcapng() {
    use crate::capture_file::{TruncationNotice, TruncationPolicy};

    let first = frame(1_700_002_000, 100, 0x11, 32);
    let second = frame(1_700_002_001, 200, 0x22, 48);
    let recover = ReaderLimits {
        truncation: TruncationPolicy::RecoverTail,
        ..ReaderLimits::default()
    };

    for format in [Format::Pcap, Format::PcapNg] {
        let one = capture(format, std::slice::from_ref(&first));
        let two = capture(format, &[first.clone(), second.clone()]);
        // Cut mid-header (3 bytes into the second record header) and mid-payload (5 bytes before EOF).
        let cut_cases = [one.len() + 3, two.len() - 5];

        for cut in cut_cases {
            let truncated = two[..cut].to_vec();

            // FailClosed (default) rejects with Error::Truncated and no truncation_notice.
            let mut strict =
                Reader::with_limits(Cursor::new(truncated.clone()), ReaderLimits::default())
                    .unwrap();
            let first_strict = strict.next_frame().unwrap().expect("first frame");
            assert_eq!(first_strict.bytes(), first.bytes());
            let error = strict.next_frame().unwrap_err();
            let (expected_context, expected_bytes, actual_bytes) = match error {
                Error::Truncated {
                    context,
                    expected,
                    actual,
                } => (context, expected, actual),
                other => panic!("expected Error::Truncated for {format}, got {other:?}"),
            };
            assert!(strict.truncation_notice().is_none());
            assert_eq!(strict.next_frame().unwrap(), None);

            // RecoverTail returns the intact prefix, records TruncationNotice, and finishes cleanly.
            let mut recovered = Reader::with_limits(Cursor::new(truncated), recover).unwrap();
            assert_eq!(recovered.truncation_notice(), None);
            assert_eq!(recovered.next_frame().unwrap(), Some(first_strict.clone()));
            assert_eq!(recovered.next_frame().unwrap(), None);
            assert_eq!(recovered.next_frame().unwrap(), None);
            let notice = recovered
                .truncation_notice()
                .expect("expected truncation notice");
            assert_eq!(
                notice,
                TruncationNotice {
                    context: expected_context,
                    expected: u64::try_from(expected_bytes).unwrap(),
                    actual: u64::try_from(actual_bytes).unwrap(),
                }
            );
            assert!(notice.to_string().contains(expected_context));
            assert!(notice.to_string().contains(&expected_bytes.to_string()));
            assert!(notice.to_string().contains(&actual_bytes.to_string()));

            // Rewind clears the notice and replays deterministically.
            recovered.rewind().unwrap();
            assert_eq!(recovered.truncation_notice(), None);
            assert_eq!(recovered.next_frame().unwrap(), Some(first_strict));
            assert_eq!(recovered.next_frame().unwrap(), None);
            assert_eq!(recovered.truncation_notice(), Some(notice));
        }
    }
}

#[test]
fn recover_tail_still_fails_closed_on_header_corruption_limits_and_cancellation() {
    use crate::capture_file::TruncationPolicy;

    let recover = ReaderLimits {
        truncation: TruncationPolicy::RecoverTail,
        ..ReaderLimits::default()
    };

    // Container header truncation must still fail closed.
    for format in [Format::Pcap, Format::PcapNg] {
        let header = capture(format, &[]);
        assert!(matches!(
            Reader::with_limits(Cursor::new(header[..10].to_vec()), recover),
            Err(Error::Truncated { .. })
        ));
    }

    // Unrecognized magic must still fail closed.
    let mut garbage = b"NOPE".to_vec();
    garbage.extend_from_slice(&[0; 20]);
    assert!(matches!(
        Reader::with_limits(Cursor::new(garbage), recover),
        Err(Error::UnrecognizedFormat { .. })
    ));

    // PCAPNG block length mismatch must still fail closed.
    let written = frame(1_700_002_100, 0, 0x33, 40);
    let mut mismatched = capture(Format::PcapNg, std::slice::from_ref(&written));
    let footer = mismatched.len() - 4;
    mismatched[footer] ^= 0x01;
    let mut reader = Reader::with_limits(Cursor::new(mismatched), recover).unwrap();
    assert!(matches!(
        reader.next_frame(),
        Err(Error::BlockLengthMismatch { .. })
    ));
    assert_eq!(reader.truncation_notice(), None);

    // Size limit exceeded must still fail closed.
    let small_limit = ReaderLimits {
        max_size: 16,
        truncation: TruncationPolicy::RecoverTail,
        ..ReaderLimits::default()
    };
    let mut reader = Reader::with_limits(
        Cursor::new(capture(Format::Pcap, std::slice::from_ref(&written))),
        small_limit,
    )
    .unwrap();
    assert!(matches!(
        reader.next_frame(),
        Err(Error::SizeLimitExceeded { .. })
    ));
    assert_eq!(reader.truncation_notice(), None);

    // Cancellation must still fail closed.
    let cancellation = crate::budget::Cancellation::default();
    let mut reader = Reader::with_limits(
        Cursor::new(capture(Format::Pcap, std::slice::from_ref(&written))),
        recover,
    )
    .unwrap()
    .with_cancellation(cancellation.clone());
    cancellation.cancel();
    assert!(matches!(reader.next_frame(), Err(Error::Cancelled(_))));
    assert_eq!(reader.truncation_notice(), None);
}

#[test]
fn compressed_truncated_captures_recover_or_surface_cleanly() {
    use crate::capture_file::TruncationPolicy;
    use std::io::Write;

    let first = frame(1_700_002_200, 0, 0x11, 32);
    let second = frame(1_700_002_201, 0, 0x22, 32);
    let mut raw_truncated = capture(Format::Pcap, &[first.clone(), second]);
    raw_truncated.truncate(raw_truncated.len() - 7);

    let recover = ReaderLimits {
        truncation: TruncationPolicy::RecoverTail,
        ..ReaderLimits::default()
    };

    for format in [compression::Format::Gzip, compression::Format::Zstd] {
        // Case 1: valid compressed stream wrapping a truncated PCAP recovers in RecoverTail.
        let mut encoder = compression::Output::new(Vec::new(), format).unwrap();
        encoder.write_all(&raw_truncated).unwrap();
        let encoded = encoder.finish().unwrap();
        let input =
            compression::Input::new(Cursor::new(encoded), compression::Limits::default()).unwrap();
        let mut reader = Reader::with_limits(input, recover).unwrap();
        assert_eq!(reader.next_frame().unwrap(), Some(first.clone()));
        assert_eq!(reader.next_frame().unwrap(), None);
        assert!(reader.truncation_notice().is_some());

        // Case 2: compressed stream itself cut short mid-stream surfaces an error cleanly.
        let full = capture(
            Format::Pcap,
            &[first.clone(), frame(1_700_002_202, 0, 0x33, 256)],
        );
        let mut encoder = compression::Output::new(Vec::new(), format).unwrap();
        encoder.write_all(&full).unwrap();
        let mut cut_compressed = encoder.finish().unwrap();
        cut_compressed.truncate(cut_compressed.len() - 4);
        let input =
            compression::Input::new(Cursor::new(cut_compressed), compression::Limits::default())
                .unwrap();
        let mut saw_error = false;
        let mut notice = None;
        match Reader::with_limits(input, recover) {
            Ok(mut reader) => {
                for item in reader.by_ref() {
                    if item.is_err() {
                        saw_error = true;
                        break;
                    }
                }
                notice = reader.truncation_notice();
            }
            Err(_) => {
                saw_error = true;
            }
        }
        assert!(
            saw_error || notice.is_some(),
            "truncated {format:?} stream must surface an error or truncation notice"
        );
    }
}

#[test]
fn truncated_error_remediation_mentions_allow_truncated() {
    use crate::error::Classified;

    let error = Error::Truncated {
        context: "pcap packet data",
        expected: 32,
        actual: 10,
    };
    let classification = error.classification();
    assert_eq!(classification.code, crate::error::Code::PacketCaptureFile);
    assert!(
        classification
            .remediation
            .is_some_and(|hint| hint.contains("--allow-truncated"))
    );

    // Truncated container headers cannot be recovered by --allow-truncated and
    // must not suggest retrying with it.
    let pcap_header = capture(Format::Pcap, &[]);
    for cut in [2, 10] {
        let error = Reader::with_limits(
            Cursor::new(pcap_header[..cut].to_vec()),
            ReaderLimits::default(),
        )
        .err()
        .expect("truncated pcap header must fail");
        assert!(
            !error
                .classification()
                .remediation
                .is_some_and(|hint| hint.contains("--allow-truncated")),
            "pcap header cut at {cut} must not suggest --allow-truncated: {error:?}"
        );
    }

    let pcapng_header = capture(Format::PcapNg, &[]);
    for cut in [2, 6, 10, 16] {
        let error = Reader::with_limits(
            Cursor::new(pcapng_header[..cut].to_vec()),
            ReaderLimits::default(),
        )
        .err()
        .expect("truncated pcapng header must fail");
        assert!(
            !error
                .classification()
                .remediation
                .is_some_and(|hint| hint.contains("--allow-truncated")),
            "pcapng header cut at {cut} must not suggest --allow-truncated: {error:?}"
        );
    }

    for malformed_context in ["pcapng packet options", "pcapng packet data"] {
        let malformed = Error::Truncated {
            context: malformed_context,
            expected: 16,
            actual: 4,
        };
        assert!(
            !malformed
                .classification()
                .remediation
                .is_some_and(|hint| hint.contains("--allow-truncated")),
            "{malformed_context} must not suggest --allow-truncated"
        );
    }
}

fn pcapng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
    let total_length = u32::try_from(12 + body.len()).unwrap();
    let mut block = Vec::with_capacity(total_length as usize);
    block.extend_from_slice(&block_type.to_le_bytes());
    block.extend_from_slice(&total_length.to_le_bytes());
    block.extend_from_slice(body);
    block.extend_from_slice(&total_length.to_le_bytes());
    block
}

fn set_finite_section_length(section: &mut [u8]) {
    let body_len = i64::try_from(section.len() - 28).unwrap();
    section[16..24].copy_from_slice(&body_len.to_le_bytes());
}

#[test]
fn recover_tail_rejects_complete_blocks_with_malformed_internal_lengths() {
    use crate::capture_file::TruncationPolicy;

    let first = frame(1_700_002_300, 0, 0x11, 32);
    let prefix = capture(Format::PcapNg, std::slice::from_ref(&first));
    let recover = ReaderLimits {
        truncation: TruncationPolicy::RecoverTail,
        ..ReaderLimits::default()
    };

    let mut bad_epb_opt_body = Vec::new();
    bad_epb_opt_body.extend_from_slice(&0_u32.to_le_bytes());
    bad_epb_opt_body.extend_from_slice(&0_u32.to_le_bytes());
    bad_epb_opt_body.extend_from_slice(&0_u32.to_le_bytes());
    bad_epb_opt_body.extend_from_slice(&4_u32.to_le_bytes());
    bad_epb_opt_body.extend_from_slice(&4_u32.to_le_bytes());
    bad_epb_opt_body.extend_from_slice(&[0xaa; 4]);
    bad_epb_opt_body.extend_from_slice(&1_u16.to_le_bytes());
    bad_epb_opt_body.extend_from_slice(&16_u16.to_le_bytes());
    let mut bad_epb_opt = prefix.clone();
    bad_epb_opt.extend_from_slice(&pcapng_block(0x0000_0006, &bad_epb_opt_body));

    let mut bad_epb_data_body = Vec::new();
    bad_epb_data_body.extend_from_slice(&0_u32.to_le_bytes());
    bad_epb_data_body.extend_from_slice(&0_u32.to_le_bytes());
    bad_epb_data_body.extend_from_slice(&0_u32.to_le_bytes());
    bad_epb_data_body.extend_from_slice(&64_u32.to_le_bytes());
    bad_epb_data_body.extend_from_slice(&64_u32.to_le_bytes());
    bad_epb_data_body.extend_from_slice(&[0xbb; 4]);
    let mut bad_epb_data = prefix.clone();
    bad_epb_data.extend_from_slice(&pcapng_block(0x0000_0006, &bad_epb_data_body));

    let mut bad_idb_body = Vec::new();
    bad_idb_body.extend_from_slice(&1_u16.to_le_bytes());
    bad_idb_body.extend_from_slice(&0_u16.to_le_bytes());
    bad_idb_body.extend_from_slice(&65535_u32.to_le_bytes());
    bad_idb_body.extend_from_slice(&1_u16.to_le_bytes());
    bad_idb_body.extend_from_slice(&12_u16.to_le_bytes());
    let mut bad_idb = prefix.clone();
    bad_idb.extend_from_slice(&pcapng_block(0x0000_0001, &bad_idb_body));

    let mut bad_shb_body = Vec::new();
    bad_shb_body.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
    bad_shb_body.extend_from_slice(&1_u16.to_le_bytes());
    bad_shb_body.extend_from_slice(&0_u16.to_le_bytes());
    bad_shb_body.extend_from_slice(&(-1_i64).to_le_bytes());
    bad_shb_body.extend_from_slice(&1_u16.to_le_bytes());
    bad_shb_body.extend_from_slice(&12_u16.to_le_bytes());
    let mut bad_shb = prefix.clone();
    bad_shb.extend_from_slice(&pcapng_block(0x0a0d_0d0a, &bad_shb_body));

    for (bytes, expected_context) in [
        (bad_epb_opt, "pcapng packet options"),
        (bad_epb_data, "pcapng packet data"),
        (bad_idb, "pcapng interface options"),
        (bad_shb, "pcapng section options"),
    ] {
        let mut reader = Reader::with_limits(Cursor::new(bytes), recover).unwrap();
        assert_eq!(reader.next_frame().unwrap().unwrap().bytes(), first.bytes());
        let error = reader.next_frame().unwrap_err();
        assert!(
            matches!(error, Error::Truncated { context, .. } if context == expected_context),
            "expected Error::Truncated({expected_context}), got {error:?}"
        );
        assert_eq!(reader.truncation_notice(), None);
    }

    let second_section = capture(Format::PcapNg, &[]);
    let mut short_shb = prefix;
    short_shb.extend_from_slice(&second_section[..14]);
    let mut reader = Reader::with_limits(Cursor::new(short_shb), recover).unwrap();
    assert_eq!(reader.next_frame().unwrap().unwrap().bytes(), first.bytes());
    assert_eq!(reader.next_frame().unwrap(), None);
    assert!(reader.truncation_notice().is_some());
}

#[test]
fn recover_tail_rewrite_clears_finite_pcapng_section_lengths() {
    use crate::capture_file::{CaptureHeader, Limits, TruncationPolicy, rewrite};

    let first = frame(1_700_002_400, 0, 0x11, 32);
    let second = frame(1_700_002_401, 0, 0x22, 48);
    let third = frame(1_700_002_402, 0, 0x33, 40);
    let recover = ReaderLimits {
        truncation: TruncationPolicy::RecoverTail,
        ..ReaderLimits::default()
    };

    let mut single = capture(Format::PcapNg, &[first.clone(), second.clone()]);
    set_finite_section_length(&mut single);
    let original_section_len = u64::try_from(single.len() - 28).unwrap();

    let mut strict_reader =
        Reader::with_limits(Cursor::new(single.clone()), ReaderLimits::default()).unwrap();
    let (strict_rewritten, strict_report) =
        rewrite(&mut strict_reader, Vec::new(), Limits::default()).unwrap();
    assert_eq!(strict_report.frames, 2);
    let strict_reread =
        Reader::with_limits(Cursor::new(strict_rewritten), ReaderLimits::default()).unwrap();
    assert!(matches!(
        strict_reread.header(),
        CaptureHeader::PcapNg(section) if section.length == Some(original_section_len)
    ));

    let truncated_single = single[..single.len() - 7].to_vec();
    let mut reader = Reader::with_limits(Cursor::new(truncated_single), recover).unwrap();
    let (rewritten, report) = rewrite(&mut reader, Vec::new(), Limits::default()).unwrap();
    assert_eq!(report.frames, 1);
    assert!(reader.truncation_notice().is_some());

    let mut reread = Reader::with_limits(Cursor::new(rewritten), ReaderLimits::default()).unwrap();
    assert!(matches!(
        reread.header(),
        CaptureHeader::PcapNg(section) if section.length.is_none()
    ));
    assert_eq!(reread.next_frame().unwrap().unwrap().bytes(), first.bytes());
    assert_eq!(reread.next_frame().unwrap(), None);

    let mut section_one = capture(Format::PcapNg, std::slice::from_ref(&first));
    set_finite_section_length(&mut section_one);
    let mut section_two = capture(Format::PcapNg, &[second.clone(), third]);
    set_finite_section_length(&mut section_two);
    let mut multi = [section_one, section_two].concat();
    multi.truncate(multi.len() - 9);

    let mut reader = Reader::with_limits(Cursor::new(multi), recover).unwrap();
    let (rewritten, report) = rewrite(&mut reader, Vec::new(), Limits::default()).unwrap();
    assert_eq!(report.frames, 2);
    assert!(reader.truncation_notice().is_some());

    let mut reread = Reader::with_limits(Cursor::new(rewritten), ReaderLimits::default()).unwrap();
    assert_eq!(reread.next_frame().unwrap().unwrap().bytes(), first.bytes());
    assert_eq!(
        reread.next_frame().unwrap().unwrap().bytes(),
        second.bytes()
    );
    assert_eq!(reread.next_frame().unwrap(), None);
}

#[test]
fn recover_tail_handles_finite_pcapng_section_ending_at_block_boundary() {
    use crate::capture_file::{CaptureHeader, Limits, TruncationNotice, TruncationPolicy, rewrite};
    use crate::error::Classified;

    let first = frame(1_700_002_500, 0, 0x11, 32);
    let second = frame(1_700_002_501, 0, 0x22, 48);
    let recover = ReaderLimits {
        truncation: TruncationPolicy::RecoverTail,
        ..ReaderLimits::default()
    };

    let one = capture(Format::PcapNg, std::slice::from_ref(&first));
    let mut two = capture(Format::PcapNg, &[first.clone(), second]);
    set_finite_section_length(&mut two);
    let remaining = u64::try_from(two.len() - one.len()).unwrap();
    let boundary_cut = two[..one.len()].to_vec();

    let mut strict =
        Reader::with_limits(Cursor::new(boundary_cut.clone()), ReaderLimits::default()).unwrap();
    assert_eq!(strict.next_frame().unwrap().unwrap().bytes(), first.bytes());
    let err = strict.next_frame().unwrap_err();
    assert!(matches!(
        err,
        Error::SectionEndedEarly { remaining: r } if r == remaining
    ));
    assert!(
        err.classification()
            .remediation
            .is_some_and(|hint| hint.contains("--allow-truncated"))
    );
    assert_eq!(strict.truncation_notice(), None);

    let mut recovered = Reader::with_limits(Cursor::new(boundary_cut.clone()), recover).unwrap();
    assert_eq!(
        recovered.next_frame().unwrap().unwrap().bytes(),
        first.bytes()
    );
    assert_eq!(recovered.next_frame().unwrap(), None);
    let expected_notice = TruncationNotice {
        context: "pcapng section",
        expected: remaining,
        actual: 0,
    };
    assert_eq!(recovered.truncation_notice(), Some(expected_notice));
    recovered.rewind().unwrap();
    assert_eq!(recovered.truncation_notice(), None);
    assert_eq!(
        recovered.next_frame().unwrap().unwrap().bytes(),
        first.bytes()
    );
    assert_eq!(recovered.next_frame().unwrap(), None);
    assert_eq!(recovered.truncation_notice(), Some(expected_notice));

    let mut rewrite_reader = Reader::with_limits(Cursor::new(boundary_cut), recover).unwrap();
    let (rewritten, report) = rewrite(&mut rewrite_reader, Vec::new(), Limits::default()).unwrap();
    assert_eq!(report.frames, 1);
    assert_eq!(rewrite_reader.truncation_notice(), Some(expected_notice));
    let mut reread = Reader::with_limits(Cursor::new(rewritten), ReaderLimits::default()).unwrap();
    assert!(matches!(
        reread.header(),
        CaptureHeader::PcapNg(section) if section.length.is_none()
    ));
    assert_eq!(reread.next_frame().unwrap().unwrap().bytes(), first.bytes());
    assert_eq!(reread.next_frame().unwrap(), None);

    // Structural section-length errors must still fail closed under RecoverTail.
    let mut header_before_boundary = two[..one.len()].to_vec();
    header_before_boundary.extend_from_slice(&capture(Format::PcapNg, &[]));
    let mut reader = Reader::with_limits(Cursor::new(header_before_boundary), recover).unwrap();
    assert_eq!(reader.next_frame().unwrap().unwrap().bytes(), first.bytes());
    assert!(matches!(
        reader.next_frame(),
        Err(Error::SectionHeaderBeforeBoundary { remaining: r }) if r == remaining
    ));
    assert_eq!(reader.truncation_notice(), None);

    let mut remainder_too_small = one.clone();
    let bad_section_len = i64::try_from(one.len() - 28 + 4).unwrap();
    remainder_too_small[16..24].copy_from_slice(&bad_section_len.to_le_bytes());
    let mut reader = Reader::with_limits(Cursor::new(remainder_too_small), recover).unwrap();
    assert_eq!(reader.next_frame().unwrap().unwrap().bytes(), first.bytes());
    assert!(matches!(
        reader.next_frame(),
        Err(Error::SectionRemainderTooSmall { remaining: 4 })
    ));
    assert_eq!(reader.truncation_notice(), None);
}

#[test]
fn next_initial_metadata_record_stops_before_packet_blocks() {
    use crate::capture_file::{MetadataBlockKind, RecordKind};

    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::ETHERNET).unwrap();
    let packet = frame(10, 0, 0xaa, 64);
    writer.write_frame(&packet).unwrap();
    let full = writer.into_inner();

    // Truncate inside the packet block body: a full scan fails, while reading only
    // initial metadata stops at the packet block header and succeeds.
    let truncated = full[..full.len() - 10].to_vec();
    let mut full_reader =
        Reader::with_limits(Cursor::new(truncated.clone()), Default::default()).unwrap();
    assert!(full_reader.next_frame().is_err());

    let mut header_reader =
        Reader::with_limits(Cursor::new(truncated), Default::default()).unwrap();
    let mut interface_blocks = 0;
    while let Some(record) = header_reader.next_initial_metadata_record().unwrap() {
        if matches!(
            record.kind,
            RecordKind::Metadata(MetadataBlockKind::InterfaceDescription { .. })
        ) {
            interface_blocks += 1;
        }
    }
    assert_eq!(interface_blocks, 1);
    assert_eq!(header_reader.interfaces().len(), 1);
    assert_eq!(header_reader.interfaces()[0].link_type, LinkType::ETHERNET);
    assert!(!header_reader.declares_fcs());
    assert!(
        header_reader
            .next_initial_metadata_record()
            .unwrap()
            .is_none()
    );

    // Classic PCAP already exposes its interface from the global header and returns None.
    let pcap_bytes = capture(Format::Pcap, &[packet]);
    let mut pcap_reader = Reader::with_limits(Cursor::new(pcap_bytes), Default::default()).unwrap();
    assert_eq!(pcap_reader.interfaces().len(), 1);
    assert!(
        pcap_reader
            .next_initial_metadata_record()
            .unwrap()
            .is_none()
    );
}

#[test]
fn next_record_flooring_floors_subnanosecond_timestamps_and_preserves_options() {
    use crate::capture_file::{Interface, RecordKind, TimestampResolution};
    use std::time::UNIX_EPOCH;

    let mut writer = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    let interface = writer
        .add_interface_description_with_options(
            Interface {
                link_type: LinkType::ETHERNET,
                snap_len: 65_535,
                timestamp_resolution: TimestampResolution::Decimal(10),
                timestamp_offset: 100,
            },
            &[],
        )
        .unwrap();
    let mut packet = frame(100, 0, 0xbb, 64);
    packet.interface = Some(interface);
    let enhanced = writer.get_ref().len();
    writer.write_frame(&packet).unwrap();
    let mut bytes = writer.into_inner();
    let mut wire_ticks = 2_005_u64.to_le_bytes();
    wire_ticks.rotate_left(4);
    bytes[enhanced + 12..enhanced + 20].copy_from_slice(&wire_ticks);

    let comment_option: [u8; 12] = [1, 0, 4, 0, b'n', b'o', b't', b'e', 0, 0, 0, 0];
    let old_len = u32::from_le_bytes(bytes[enhanced + 4..enhanced + 8].try_into().unwrap());
    let new_len = old_len + 12;
    bytes.truncate(bytes.len() - 4);
    bytes.extend_from_slice(&comment_option);
    bytes.extend_from_slice(&new_len.to_le_bytes());
    bytes[enhanced + 4..enhanced + 8].copy_from_slice(&new_len.to_le_bytes());

    let mut strict = Reader::with_limits(Cursor::new(bytes.clone()), Default::default()).unwrap();
    assert!(strict.next_record().unwrap().is_some());
    assert!(matches!(
        strict.next_record(),
        Err(Error::MetadataNotRepresentable {
            format: Format::PcapNg,
            field: "sub-nanosecond timestamp",
        })
    ));

    let mut flooring = Reader::with_limits(Cursor::new(bytes), Default::default()).unwrap();
    assert!(matches!(
        flooring.next_record_flooring().unwrap().unwrap().kind,
        RecordKind::Metadata(_)
    ));
    let record = flooring.next_record_flooring().unwrap().unwrap();
    match record.kind {
        RecordKind::Packet { options, .. } => {
            assert_eq!(options.len(), 1);
            assert_eq!(options[0].code, 1);
            assert_eq!(options[0].value.as_ref(), b"note");
        }
        other => panic!("expected packet record, got {other:?}"),
    }
    assert_eq!(
        record.frame.unwrap().timestamp,
        Some(UNIX_EPOCH + Duration::new(100, 200))
    );
    assert!(flooring.next_record_flooring().unwrap().is_none());
}

#[test]
fn next_initial_metadata_record_rejects_section_header_before_finite_boundary() {
    let shb = |section_len: i64| {
        let mut block = Vec::with_capacity(28);
        block.extend_from_slice(&0x0a0d_0d0a_u32.to_le_bytes());
        block.extend_from_slice(&28_u32.to_le_bytes());
        block.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
        block.extend_from_slice(&1_u16.to_le_bytes());
        block.extend_from_slice(&0_u16.to_le_bytes());
        block.extend_from_slice(&section_len.to_le_bytes());
        block.extend_from_slice(&28_u32.to_le_bytes());
        block
    };

    let mut bytes = shb(64);
    bytes.extend_from_slice(&shb(-1));

    let mut reader = Reader::with_limits(Cursor::new(bytes), Default::default()).unwrap();
    assert!(matches!(
        reader.next_initial_metadata_record(),
        Err(Error::SectionHeaderBeforeBoundary { remaining: 64 })
    ));

    let mut packet_crossing = shb(32);
    packet_crossing.extend_from_slice(&0x0000_0006_u32.to_le_bytes());
    packet_crossing.extend_from_slice(&64_u32.to_le_bytes());
    let mut reader = Reader::with_limits(Cursor::new(packet_crossing), Default::default()).unwrap();
    assert!(matches!(
        reader.next_initial_metadata_record(),
        Err(Error::BlockCrossesSectionBoundary {
            block_length: 64,
            remaining: 32,
        })
    ));

    let idb = {
        let mut block = Vec::with_capacity(20);
        block.extend_from_slice(&0x0000_0001_u32.to_le_bytes());
        block.extend_from_slice(&20_u32.to_le_bytes());
        block.extend_from_slice(&1_u16.to_le_bytes());
        block.extend_from_slice(&0_u16.to_le_bytes());
        block.extend_from_slice(&65_535_u32.to_le_bytes());
        block.extend_from_slice(&20_u32.to_le_bytes());
        block
    };

    let mut zero_eof = Reader::with_limits(Cursor::new(shb(0)), Default::default()).unwrap();
    assert!(zero_eof.next_initial_metadata_record().unwrap().is_none());

    let mut zero_next_section = shb(0);
    zero_next_section.extend_from_slice(&shb(-1));
    let mut reader =
        Reader::with_limits(Cursor::new(zero_next_section), Default::default()).unwrap();
    assert!(reader.next_initial_metadata_record().unwrap().is_none());

    let mut zero_packet = shb(0);
    zero_packet.extend_from_slice(&0x0000_0006_u32.to_le_bytes());
    zero_packet.extend_from_slice(&32_u32.to_le_bytes());
    let mut header_reader =
        Reader::with_limits(Cursor::new(zero_packet.clone()), Default::default()).unwrap();
    assert!(matches!(
        header_reader.next_initial_metadata_record(),
        Err(Error::BlockCrossesSectionBoundary {
            block_length: 32,
            remaining: 0,
        })
    ));
    let mut full_reader =
        Reader::with_limits(Cursor::new(zero_packet), Default::default()).unwrap();
    assert!(matches!(
        full_reader.next_record(),
        Err(Error::BlockCrossesSectionBoundary {
            block_length: 32,
            remaining: 0,
        })
    ));

    let mut exhausted_after_idb_packet = shb(20);
    exhausted_after_idb_packet.extend_from_slice(&idb);
    exhausted_after_idb_packet.extend_from_slice(&0x0000_0006_u32.to_le_bytes());
    exhausted_after_idb_packet.extend_from_slice(&32_u32.to_le_bytes());
    let mut reader =
        Reader::with_limits(Cursor::new(exhausted_after_idb_packet), Default::default()).unwrap();
    assert!(reader.next_initial_metadata_record().unwrap().is_some());
    assert!(matches!(
        reader.next_initial_metadata_record(),
        Err(Error::BlockCrossesSectionBoundary {
            block_length: 32,
            remaining: 0,
        })
    ));

    let mut exhausted_after_idb_section = shb(20);
    exhausted_after_idb_section.extend_from_slice(&idb);
    exhausted_after_idb_section.extend_from_slice(&shb(-1));
    let mut reader =
        Reader::with_limits(Cursor::new(exhausted_after_idb_section), Default::default()).unwrap();
    assert!(reader.next_initial_metadata_record().unwrap().is_some());
    assert!(reader.next_initial_metadata_record().unwrap().is_none());
}

#[test]
fn source_timestamp_preserves_subnanosecond_and_cross_resolution_order() {
    use crate::capture_file::{Interface, RecordKind, TimestampResolution};

    let mut writer = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    let dec10 = writer
        .add_interface_description_with_options(
            Interface {
                link_type: LinkType::ETHERNET,
                snap_len: 65_535,
                timestamp_resolution: TimestampResolution::Decimal(10),
                timestamp_offset: 100,
            },
            &[],
        )
        .unwrap();
    let bin1 = writer
        .add_interface_description_with_options(
            Interface {
                link_type: LinkType::ETHERNET,
                snap_len: 65_535,
                timestamp_resolution: TimestampResolution::Binary(1),
                timestamp_offset: 100,
            },
            &[],
        )
        .unwrap();
    let dec9 = writer
        .add_interface_description_with_options(
            Interface {
                link_type: LinkType::ETHERNET,
                snap_len: 65_535,
                timestamp_resolution: TimestampResolution::Decimal(9),
                timestamp_offset: 100,
            },
            &[],
        )
        .unwrap();

    let specs = [
        (dec10, 2_001_u64),
        (dec10, 2_009_u64),
        (bin1, 1_u64),
        (dec9, 500_000_000_u64),
        (dec9, 500_000_001_u64),
    ];
    let mut offsets = Vec::with_capacity(specs.len());
    for &(iface, _) in &specs {
        let mut packet = frame(100, 0, 0xcc, 64);
        packet.interface = Some(iface);
        offsets.push(writer.get_ref().len());
        writer.write_frame(&packet).unwrap();
    }
    let mut bytes = writer.into_inner();
    for (offset, &(_, ticks)) in offsets.into_iter().zip(&specs) {
        let mut wire_ticks = ticks.to_le_bytes();
        wire_ticks.rotate_left(4);
        bytes[offset + 12..offset + 20].copy_from_slice(&wire_ticks);
    }

    let mut reader = Reader::with_limits(Cursor::new(bytes), Default::default()).unwrap();
    let mut timestamps = Vec::new();
    while let Some(record) = reader.next_record_flooring().unwrap() {
        if matches!(record.kind, RecordKind::Packet { .. }) {
            timestamps.push(record.source_timestamp().unwrap());
        }
    }
    assert_eq!(timestamps.len(), 5);
    assert!(timestamps[0] < timestamps[1]);
    assert!(timestamps[1] < timestamps[2]);
    assert_eq!(timestamps[2], timestamps[3]);
    assert!(timestamps[3] < timestamps[4]);
}

#[test]
fn next_initial_metadata_record_recovers_tail_truncation_and_rejects_structural_corruption() {
    use crate::capture_file::{MetadataBlockKind, RecordKind, TruncationNotice, TruncationPolicy};

    let recover = ReaderLimits {
        truncation: TruncationPolicy::RecoverTail,
        ..ReaderLimits::default()
    };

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

    let mut truncated_second_idb = Vec::new();
    truncated_second_idb.extend_from_slice(&shb);
    truncated_second_idb.extend_from_slice(&idb);
    truncated_second_idb.extend_from_slice(&idb[..14]);

    let mut reader = Reader::with_limits(Cursor::new(truncated_second_idb), recover).unwrap();
    let first = reader.next_initial_metadata_record().unwrap().unwrap();
    assert!(matches!(
        first.kind,
        RecordKind::Metadata(MetadataBlockKind::InterfaceDescription { .. })
    ));
    assert!(reader.next_initial_metadata_record().unwrap().is_none());
    assert_eq!(
        reader.truncation_notice(),
        Some(TruncationNotice {
            context: "pcapng block",
            expected: 12,
            actual: 6,
        })
    );

    let mut finite_shb = shb.clone();
    finite_shb[16..24].copy_from_slice(&40_i64.to_le_bytes());
    let mut early_section_eof = Vec::new();
    early_section_eof.extend_from_slice(&finite_shb);
    early_section_eof.extend_from_slice(&idb);

    let mut reader = Reader::with_limits(Cursor::new(early_section_eof), recover).unwrap();
    assert!(reader.next_initial_metadata_record().unwrap().is_some());
    assert!(reader.next_initial_metadata_record().unwrap().is_none());
    assert_eq!(
        reader.truncation_notice(),
        Some(TruncationNotice {
            context: "pcapng section",
            expected: 20,
            actual: 0,
        })
    );

    let mut bad_shb = shb;
    bad_shb[16..24].copy_from_slice(&24_i64.to_le_bytes());
    let mut remainder_too_small = Vec::new();
    remainder_too_small.extend_from_slice(&bad_shb);
    remainder_too_small.extend_from_slice(&idb);

    let mut reader = Reader::with_limits(Cursor::new(remainder_too_small), recover).unwrap();
    assert!(reader.next_initial_metadata_record().unwrap().is_some());
    assert!(matches!(
        reader.next_initial_metadata_record(),
        Err(Error::SectionRemainderTooSmall { remaining: 4 })
    ));
    assert_eq!(reader.truncation_notice(), None);
}
