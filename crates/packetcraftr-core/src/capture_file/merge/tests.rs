// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

fn merge_source<'a>(name: &str, capture: &'a [u8]) -> crate::capture_file::MergeSource<&'a [u8]> {
    use crate::capture_file::{MergeSource, Reader};

    MergeSource {
        name: name.to_owned(),
        reader: Reader::with_limits(capture, Default::default()).unwrap(),
    }
}

fn timed_frame(micros: u64, marker: u8, length: usize) -> crate::frame::Frame {
    use crate::frame::{Frame, LinkType};
    use std::time::{Duration, UNIX_EPOCH};

    Frame::new(
        Some(UNIX_EPOCH + Duration::from_micros(micros)),
        LinkType::ETHERNET,
        vec![marker; length],
    )
    .unwrap()
}

fn timed_capture(format: crate::capture_file::Format, frames: &[(u64, u8, usize)]) -> Vec<u8> {
    use crate::capture_file::Writer;
    use crate::frame::LinkType;

    let mut writer = Writer::new(Vec::new(), format, LinkType::ETHERNET).unwrap();
    for &(time, marker, length) in frames {
        writer
            .write_frame(&timed_frame(time, marker, length))
            .unwrap();
    }
    writer.flush().unwrap();
    writer.into_inner()
}

fn read_frames(capture: &[u8]) -> Vec<crate::frame::Frame> {
    use crate::capture_file::Reader;

    Reader::with_limits(capture, Default::default())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn little_endian_pcapng(frame: &crate::frame::Frame) -> crate::capture_file::Writer<Vec<u8>> {
    use crate::capture_file::{Endianness, PcapNgOptions, Writer};

    let mut writer = Writer::pcapng_with_options(
        Vec::new(),
        PcapNgOptions {
            endianness: Endianness::Little,
            ..Default::default()
        },
    )
    .unwrap();
    writer.add_interface(frame.link_type).unwrap();
    writer
}

fn untimed_pcapng_block(frame: &crate::frame::Frame) -> Vec<u8> {
    let padding = [0; 3];
    let pad = &padding[..frame.bytes().len().next_multiple_of(4) - frame.bytes().len()];
    let block_size = 16 + u32::try_from(frame.bytes().len() + pad.len()).unwrap();
    [
        &3_u32.to_le_bytes()[..],
        &block_size.to_le_bytes(),
        &frame.original_length().to_le_bytes(),
        frame.bytes(),
        pad,
        &block_size.to_le_bytes(),
    ]
    .concat()
}

#[test]
fn merge_honors_source_count_and_name_limits() {
    use crate::capture_file::{Error, MAX_MERGE_SOURCES, MergeLimits, Writer, merge};

    let capture = Writer::pcapng_with_options(Vec::new(), Default::default())
        .unwrap()
        .into_inner();
    let longest_name = "é".repeat(2048);
    let long_name = format!("{longest_name}x");
    let limits = MergeLimits {
        max_sources: 1,
        ..Default::default()
    };
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    let report = merge(
        &mut [merge_source(&longest_name, &capture)],
        &mut output,
        limits,
    )
    .unwrap();
    assert_eq!(report.source_frames, [0]);

    for mut sources in [
        vec![],
        vec![
            merge_source("first", &capture),
            merge_source("second", &capture),
        ],
        vec![merge_source(&long_name, &capture)],
    ] {
        assert!(matches!(
            merge(&mut sources, &mut output, limits),
            Err(Error::MergeSources { maximum: 1 })
        ));
    }
    for max_sources in [0, MAX_MERGE_SOURCES + 1] {
        assert!(matches!(
            merge(
                &mut [merge_source("source", &capture)],
                &mut output,
                MergeLimits {
                    max_sources,
                    ..limits
                },
            ),
            Err(Error::MergeSources {
                maximum: MAX_MERGE_SOURCES
            })
        ));
    }
}

#[test]
fn merge_validates_order_options_and_requires_pcapng_output() {
    use crate::capture_file::{
        Error, Format, MAX_REORDER_FRAMES, MergeLimits, MergeOrder, Writer, merge,
    };
    use crate::frame::LinkType;

    let capture = Writer::pcapng_with_options(Vec::new(), Default::default())
        .unwrap()
        .into_inner();
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    let merge_with_order = |output: &mut Writer<Vec<u8>>, order, max_reorder_frames| {
        merge(
            &mut [merge_source("source", &capture)],
            output,
            MergeLimits {
                order,
                max_reorder_frames,
                ..Default::default()
            },
        )
    };
    merge_with_order(&mut output, MergeOrder::Chronological, MAX_REORDER_FRAMES).unwrap();
    for (order, window) in [
        (MergeOrder::Chronological, MAX_REORDER_FRAMES + 1),
        (MergeOrder::Append, 1),
    ] {
        assert!(matches!(
            merge_with_order(&mut output, order, window),
            Err(Error::MergeOption(_))
        ));
    }
    let mut classic = Writer::new(Vec::new(), Format::Pcap, LinkType::ETHERNET).unwrap();
    assert!(matches!(
        merge_with_order(&mut classic, MergeOrder::Chronological, 0),
        Err(Error::WrongWriterFormat {
            expected: Format::PcapNg,
            actual: Format::Pcap
        })
    ));
}

#[test]
fn merge_counts_interfaces_across_capture_formats() {
    use crate::capture_file::{Error, Format, MergeLimits, Writer, merge};
    use crate::frame::LinkType;

    let classic = Writer::new(Vec::new(), Format::Pcap, LinkType::ETHERNET)
        .unwrap()
        .into_inner();
    let pcapng = Writer::new(Vec::new(), Format::PcapNg, LinkType::ETHERNET)
        .unwrap()
        .into_inner();
    for second in [&classic, &pcapng] {
        let merge_with_limit = |max_interfaces| {
            let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
            merge(
                &mut [
                    merge_source("first", &classic),
                    merge_source("second", second),
                ],
                &mut output,
                MergeLimits {
                    max_interfaces,
                    ..Default::default()
                },
            )
        };
        assert_eq!(merge_with_limit(2).unwrap().source_frames, [0, 0]);
        assert!(matches!(
            merge_with_limit(1),
            Err(Error::TotalInterfaceLimit { limit: 1 })
        ));
    }
}

fn merge_pcapng_section(
    endianness: crate::capture_file::Endianness,
    frame: &crate::frame::Frame,
    fcs_bits: u8,
) -> Vec<u8> {
    use crate::capture_file::{
        Interface, PcapNgOption, PcapNgOptions, TimestampResolution, Writer,
    };

    const IF_FCS_LENGTH_OPTION: u16 = 13;

    let mut writer = Writer::pcapng_with_options(
        Vec::new(),
        PcapNgOptions {
            endianness,
            ..Default::default()
        },
    )
    .unwrap();
    writer
        .add_interface_description_with_options(
            Interface {
                link_type: frame.link_type,
                snap_len: 128,
                timestamp_resolution: TimestampResolution::Decimal(9),
                timestamp_offset: 0,
            },
            &[PcapNgOption {
                code: IF_FCS_LENGTH_OPTION,
                value: vec![fcs_bits].into(),
            }],
        )
        .unwrap();
    writer.write_frame(frame).unwrap();
    writer.into_inner()
}

#[test]
fn merge_preserves_frames_and_interface_provenance_across_sections() {
    use crate::capture_file::{Endianness, MetadataBlockKind, Reader, RecordKind, Writer, merge};
    use crate::frame::{Direction, Frame, LinkType};
    use std::time::{Duration, UNIX_EPOCH};

    const COMMENT_OPTION: u16 = 1;

    let cases = [
        (
            Endianness::Little,
            Direction::Inbound,
            LinkType::ETHERNET,
            1,
        ),
        (Endianness::Big, Direction::Outbound, LinkType::RAW, 2),
    ];
    let frames = cases.map(|(_, direction, link_type, marker)| {
        let mut frame = Frame::new(
            Some(UNIX_EPOCH + Duration::from_secs(u64::from(marker))),
            link_type,
            vec![marker],
        )
        .unwrap();
        frame.direction = Some(direction);
        frame
    });
    let capture = cases
        .into_iter()
        .zip(&frames)
        .flat_map(|((endianness, ..), frame)| merge_pcapng_section(endianness, frame, 0))
        .collect::<Vec<_>>();
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    let report = merge(
        &mut [merge_source("mixed", &capture)],
        &mut output,
        Default::default(),
    )
    .unwrap();
    assert_eq!(report.source_metadata_records, 3);
    assert_eq!(report.interfaces.len(), frames.len());

    let bytes = output.into_inner();
    let mut reader = Reader::with_limits(bytes.as_slice(), Default::default()).unwrap();
    let records: Vec<_> = std::iter::from_fn(|| reader.next_record().unwrap()).collect();
    assert_eq!(
        records
            .iter()
            .filter(|record| {
                matches!(
                    record.kind,
                    RecordKind::Metadata(MetadataBlockKind::Section(_))
                )
            })
            .count(),
        0
    );
    let interfaces: Vec<_> = records
        .iter()
        .filter_map(|record| match &record.kind {
            RecordKind::Metadata(MetadataBlockKind::InterfaceDescription {
                global_id,
                options,
                ..
            }) => Some((*global_id, options)),
            _ => None,
        })
        .collect();
    assert_eq!(interfaces.len(), frames.len());
    let actual_frames: Vec<_> = records
        .iter()
        .filter_map(|record| record.frame.as_ref())
        .collect();
    assert_eq!(actual_frames.len(), frames.len());
    for (section, (actual, mut expected)) in actual_frames.into_iter().zip(frames).enumerate() {
        let output_id = actual.interface.unwrap();
        let mapping = report
            .interfaces
            .iter()
            .find(|mapping| mapping.output_interface == output_id)
            .unwrap();
        let (_, options) = interfaces.iter().find(|(id, _)| *id == output_id).unwrap();
        assert_eq!(mapping.source, 0);
        assert_eq!(mapping.source_name, "mixed");
        assert_eq!(mapping.section, Some(u64::try_from(section).unwrap()));
        assert_eq!(mapping.local_interface, Some(0));
        assert_eq!(mapping.global_interface, u32::try_from(section).unwrap());
        let comment = options
            .iter()
            .find(|option| option.code == COMMENT_OPTION)
            .unwrap();
        let provenance: serde_json::Value = serde_json::from_slice(&comment.value).unwrap();
        assert_eq!(
            provenance,
            serde_json::json!({
                "schema": "packetcraftr.capture-source/v1",
                "source": mapping.source,
                "source_name": mapping.source_name,
                "section": mapping.section,
                "local_interface": mapping.local_interface,
                "global_interface": mapping.global_interface,
            })
        );

        expected.interface = Some(mapping.output_interface);
        assert_eq!(actual, &expected);
    }
}

#[test]
fn merge_rejects_fcs_declared_in_a_later_section() {
    use crate::capture_file::{Endianness, Error, Writer, merge};
    use crate::frame::{Frame, LinkType};
    use std::time::UNIX_EPOCH;

    let frame = Frame::new(Some(UNIX_EPOCH), LinkType::ETHERNET, vec![1]).unwrap();
    let capture = [
        merge_pcapng_section(Endianness::Little, &frame, 0),
        merge_pcapng_section(Endianness::Little, &frame, 32),
    ]
    .concat();
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    assert!(matches!(
        merge(
            &mut [merge_source("source", &capture)],
            &mut output,
            Default::default(),
        ),
        Err(Error::MergeMetadata {
            input: 0,
            field: "declared frame check sequence"
        })
    ));
}

#[test]
fn chronological_merge_interleaves_timestamps_and_reports_source_totals() {
    use crate::capture_file::{Format, Writer, merge};

    let first = timed_capture(
        Format::Pcap,
        &[(1, 10, 1), (2, 20, 1), (2, 30, 1), (7, 40, 1)],
    );
    let second = timed_capture(Format::PcapNg, &[(1, 50, 1), (2, 60, 1), (3, 70, 1)]);
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    let report = merge(
        &mut [
            merge_source("first", &first),
            merge_source("second", &second),
        ],
        &mut output,
        Default::default(),
    )
    .unwrap();

    assert_eq!(report.frames, 7);
    assert_eq!(report.captured_bytes, 7);
    assert_eq!(report.source_frames, [4, 3]);
    let frames = read_frames(&output.into_inner());
    let markers: Vec<_> = frames.iter().map(|frame| frame.bytes()[0]).collect();
    assert_eq!(markers, [10, 50, 20, 30, 60, 70, 40]);
    let times: Vec<_> = frames
        .iter()
        .map(|frame| frame.timestamp.unwrap())
        .collect();
    assert!(times.windows(2).all(|pair| pair[0] <= pair[1]));
}

#[test]
fn reorder_window_repairs_small_inversions_and_rejects_larger_regressions() {
    use crate::capture_file::{Error, Format, MergeLimits, Writer, merge};

    let repairable = timed_capture(
        Format::Pcap,
        &[(2, 0, 1), (1, 1, 1), (2, 2, 1), (4, 3, 1), (3, 4, 1)],
    );
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    let limits = MergeLimits {
        max_reorder_frames: 2,
        ..Default::default()
    };
    merge(
        &mut [merge_source("repairable", &repairable)],
        &mut output,
        limits,
    )
    .unwrap();
    let frames = read_frames(&output.into_inner());
    let markers: Vec<_> = frames.iter().map(|frame| frame.bytes()[0]).collect();
    assert_eq!(markers, [1, 0, 2, 4, 3]);

    let regressive = timed_capture(Format::Pcap, &[(2, 0, 1), (3, 1, 1), (1, 2, 1)]);
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    assert!(matches!(
        merge(
            &mut [merge_source("regressive", &regressive)],
            &mut output,
            limits,
        ),
        Err(Error::MergeClockRegression { input: 0, frame: 3 })
    ));
}

#[test]
fn append_merge_puts_simple_packets_on_the_first_interface_of_a_section() {
    use crate::capture_file::{
        Error, MergeLimits, MergeOrder, MetadataBlockKind, Reader, RecordKind, Writer, merge,
    };
    use crate::frame::{Frame, LinkType};
    use std::time::UNIX_EPOCH;

    let timed = Frame::new(Some(UNIX_EPOCH), LinkType::ETHERNET, vec![1, 2, 3, 4]).unwrap();
    let mut timed_writer = little_endian_pcapng(&timed);
    timed_writer.write_frame(&timed).unwrap();
    let timed_capture = timed_writer.into_inner();

    let untimed = Frame::new(None, LinkType::ETHERNET, vec![5, 6, 7]).unwrap();
    let mut untimed_capture = little_endian_pcapng(&untimed).into_inner();
    untimed_capture.extend(untimed_pcapng_block(&untimed));

    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    assert!(matches!(
        merge(
            &mut [
                merge_source("timed", &timed_capture),
                merge_source("untimed", &untimed_capture),
            ],
            &mut output,
            Default::default(),
        ),
        Err(Error::MergeSource {
            input: 1,
            frame: 1,
            ..
        })
    ));

    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    let report = merge(
        &mut [
            merge_source("timed", &timed_capture),
            merge_source("untimed", &untimed_capture),
        ],
        &mut output,
        MergeLimits {
            order: MergeOrder::Append,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.source_frames, [1, 1]);

    let bytes = output.into_inner();
    let frames = read_frames(&bytes);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].timestamp, timed.timestamp);
    assert_eq!(frames[1].timestamp, None);
    assert_eq!(frames[0].interface, Some(0));
    assert_eq!(frames[1].interface, Some(1));

    let mut reader = Reader::with_limits(bytes.as_slice(), Default::default()).unwrap();
    let sections = std::iter::from_fn(|| reader.next_record().unwrap())
        .filter(|record| {
            matches!(
                record.kind,
                RecordKind::Metadata(MetadataBlockKind::Section(_))
            )
        })
        .count();
    assert_eq!(sections, 1);
}

#[test]
fn merge_starts_sections_when_the_output_interface_limit_is_full() {
    use crate::capture_file::{
        Endianness, MetadataBlockKind, PcapNgOptions, Reader, RecordKind, Writer, merge,
    };
    use crate::frame::{Frame, LinkType};
    use std::time::{Duration, UNIX_EPOCH};

    let frames = [1_u8, 2].map(|marker| {
        Frame::new(
            Some(UNIX_EPOCH + Duration::from_secs(u64::from(marker))),
            LinkType::ETHERNET,
            vec![marker],
        )
        .unwrap()
    });
    let capture = frames
        .iter()
        .flat_map(|frame| merge_pcapng_section(Endianness::Little, frame, 0))
        .collect::<Vec<_>>();
    let mut output = Writer::pcapng_with_options(
        Vec::new(),
        PcapNgOptions {
            max_interfaces: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let report = merge(
        &mut [merge_source("mixed", &capture)],
        &mut output,
        Default::default(),
    )
    .unwrap();
    assert_eq!(report.interfaces.len(), 2);
    assert_eq!(
        report
            .interfaces
            .iter()
            .map(|interface| interface.output_interface)
            .collect::<Vec<_>>(),
        [0, 1]
    );

    let bytes = output.into_inner();
    let actual = read_frames(&bytes);
    assert_eq!(actual.len(), 2);
    assert_eq!(actual[0].interface, Some(0));
    assert_eq!(actual[1].interface, Some(1));
    assert_eq!(actual[0].bytes().as_ref(), [1]);
    assert_eq!(actual[1].bytes().as_ref(), [2]);

    let mut reader = Reader::with_limits(bytes.as_slice(), Default::default()).unwrap();
    let sections = std::iter::from_fn(|| reader.next_record().unwrap())
        .filter(|record| {
            matches!(
                record.kind,
                RecordKind::Metadata(MetadataBlockKind::Section(_))
            )
        })
        .count();
    assert_eq!(sections, 1);
}

#[test]
fn merge_enforces_stream_budgets_after_committing_only_complete_frames() {
    use crate::capture_file::{Error, Format, Limits, MergeLimits, Writer, merge};

    let capture = timed_capture(Format::Pcap, &[(1, 1, 20), (2, 2, 20)]);
    let limits = MergeLimits {
        streams: Limits {
            max_frames: 1,
            max_bytes: 100,
        },
        ..Default::default()
    };
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    assert!(matches!(
        merge(&mut [merge_source("source", &capture)], &mut output, limits,),
        Err(Error::FrameLimitExceeded {
            actual: 2,
            limit: 1
        })
    ));
    assert_eq!(output.frames_written(), 1);
    assert_eq!(output.captured_bytes_written(), 20);

    let limits = MergeLimits {
        streams: Limits {
            max_frames: 10,
            max_bytes: 20,
        },
        ..Default::default()
    };
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    assert!(matches!(
        merge(&mut [merge_source("source", &capture)], &mut output, limits,),
        Err(Error::StreamByteLimitExceeded {
            actual: 40,
            limit: 20
        })
    ));
    assert_eq!(output.frames_written(), 1);
    assert_eq!(output.captured_bytes_written(), 20);
}
